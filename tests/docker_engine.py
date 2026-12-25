"""Run Docker Engine and a local BusyBox image in a diskless, offline QEMU VM.

Requires trusted Linux amd64 Docker, containerd, runc, static BusyBox and
QEMU binaries. The host daemon, its images and its config are never used.
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import linux_vm


INIT = linux_vm.INIT + r"""
(
    set -e
    mkdir -p /var/lib /var/log /etc/docker
    ln -s /run /var/run
    echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
    echo 'root:x:0:' >/etc/group
    echo 'docker:x:999:' >>/etc/group
    echo '127.0.0.1 localhost' >/etc/hosts
    touch /etc/resolv.conf
    ip link set lo up
    export HOME=/root
    # Mirror the writable service cgroup a system daemon normally inherits.
    mkdir -p /sys/fs/cgroup/system.slice/docker.service
    echo 0 >/sys/fs/cgroup/system.slice/docker.service/cgroup.procs
    dockerd --exec-opt native.cgroupdriver=cgroupfs --storage-driver=vfs \
        --bridge=none --userland-proxy=false --iptables=false --ip-masq=false \
        --ip-forward=false -H unix:///run/docker.sock >/tmp/daemon.log 2>&1 &
    daemon=$!
    for i in $(seq 100); do
        [ -S /run/docker.sock ] && break
        kill -0 "$daemon"
        sleep 0.2
    done
    docker version --format '{{.Server.Version}}'
    ln -s /bin/runb /bin/containerd-shim-runb-v1
    runb install --shim </dev/null >/tmp/install 2>&1 || { cat /tmp/install; exit 1; }
    kill -HUP "$daemon"
    for i in $(seq 20); do
        docker info --format '{{json .Runtimes}}' >/tmp/runtimes
        grep -q '"runb":' /tmp/runtimes && break
        sleep 0.2
    done
    grep -q '"runb":' /tmp/runtimes
    mkdir -p /tmp/img/bin /tmp/img/dev /tmp/img/proc /tmp/img/sys /tmp/img/etc /tmp/img/tmp
    cp /bin/busybox /tmp/img/bin/
    ln -s busybox /tmp/img/bin/uname
    ln -s busybox /tmp/img/bin/sh
    tar -C /tmp/img -cf - . | docker import - local/busybox:demo
    guest() {
        timeout 45 docker run --rm --runtime=runb --network=none local/busybox:demo "$@"
    }
    guest uname -r >/tmp/release
    cat /tmp/release
    grep -qxF '6.1.0-bvisor' /tmp/release
    status=0
    guest sh -c 'echo "guest pid $$"; exit 17' >/tmp/pid || status=$?
    cat /tmp/pid
    echo "exit $status"
    [ "$status" = 17 ]
    grep -qxF 'guest pid 1' /tmp/pid
    docker ps -aq >/tmp/tasks
    [ ! -s /tmp/tasks ]
    echo 'Docker checks passed'
)
if [ "$?" != 0 ]; then tail -20 /tmp/daemon.log; fi
poweroff -f
"""


def build_image(args, tmp):
    root = linux_vm.root_tree(args, tmp)
    shutil.copy(args.runtime, root / "bin/runb")
    for name in ["docker", "dockerd", "containerd", "containerd-shim-runc-v2", "runc"]:
        binary = shutil.which(name)
        if not binary:
            raise FileNotFoundError(f"missing {name} on PATH")
        shutil.copy(binary, root / "usr/bin" / name)
        libs = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10)
        for path in re.findall(r"(/\S+) \(0x", libs.stdout):
            dest = root / path.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, dest)
    return linux_vm.pack_image(root, tmp, INIT)


def main():
    args = linux_vm.parser_for(__doc__).parse_args()
    with tempfile.TemporaryDirectory() as directory:
        image = build_image(args, Path(directory))
        if "Docker checks passed" not in linux_vm.boot(args, image, memory="1536M", timeout=300):
            raise RuntimeError("Docker guest output, status or cleanup check failed")


if __name__ == "__main__":
    main()
