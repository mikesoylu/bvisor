"""Run Docker Engine and a local BusyBox image in a diskless, offline QEMU VM.

Requires trusted Linux amd64 Docker, containerd, runc, static BusyBox and
QEMU binaries. The host daemon, its images and its config are never used.
"""
from pathlib import Path
import re
import shutil
import struct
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
    runb install --shim --default </dev/null >/tmp/install 2>&1 || { cat /tmp/install; exit 1; }
    runb install --shim --fuse=false --runtime=runb-no-fuse </dev/null >/tmp/install 2>&1 || { cat /tmp/install; exit 1; }
    kill -HUP "$daemon"
    for i in $(seq 20); do
        docker info --format '{{json .Runtimes}}' >/tmp/runtimes
        grep -q '"runb":' /tmp/runtimes && break
        sleep 0.2
    done
    grep -q '"runb":' /tmp/runtimes
    grep -q '"runb-no-fuse":' /tmp/runtimes
    test "$(docker info --format '{{.DefaultRuntime}}')" = runb
    mkdir -p /tmp/img/bin /tmp/img/dev /tmp/img/proc /tmp/img/sys /tmp/img/etc /tmp/img/tmp
    # Include real group memberships like those in the registry images.
    echo 'root:x:0:0:root:/root:/bin/sh' >/tmp/img/etc/passwd
    printf 'root:x:0:root\nbin:x:1:root\nwheel:x:10:root\n' >/tmp/img/etc/group
    cp /bin/busybox /tmp/img/bin/
    cp -r /etc/fuse-probe /tmp/img/
    ln -s busybox /tmp/img/bin/uname
    ln -s busybox /tmp/img/bin/sh
    tar -C /tmp/img -cf - . | docker import - local/busybox:demo
    guest() {
        timeout 45 docker run --rm --network=none local/busybox:demo "$@"
    }
    guest uname -r >/tmp/release
    cat /tmp/release
    grep -qxF '6.1.0-bvisor' /tmp/release
    test "$(guest /bin/busybox id -G)" = "0 1 10"
    task=$(docker run --rm -d --network=none local/busybox:demo /bin/busybox sleep 90)
    test "$(docker exec "$task" /bin/busybox id -G)" = "0 1 10"
    test "$(docker exec --user 0:0 "$task" /bin/busybox id -G)" = "0"
    docker rm -f "$task"
    echo 'Docker default runtime and group checks passed'
    timeout 45 docker run --rm --network=none --read-only --tmpfs /work:mode=1777 local/busybox:demo \
        sh -ec '/bin/busybox touch /work/ok; ! /bin/busybox touch /tmp/must-fail'
    echo 'Docker read-only root and private tmpfs checks passed'
    status=0
    guest sh -c 'echo "guest pid $$"; exit 17' >/tmp/pid || status=$?
    cat /tmp/pid
    echo "exit $status"
    [ "$status" = 17 ]
    grep -qxF 'guest pid 1' /tmp/pid
    timeout 45 docker run --rm --runtime=runb-no-fuse --network=none local/busybox:demo sh -ec 'test ! -e /dev/fuse'
    guest sh -ec 'test -c /dev/fuse; exec 3<>/dev/fuse; echo "guest FUSE device opened"'
    # The Docker default profile filters mount. Use a narrow allowlist
    # for this static BusyBox probe. All capabilities stay dropped.
    cat >/tmp/fuse.json <<'EOF'
{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"action":"SCMP_ACT_ALLOW","names":[
  "read","write","close","open","openat","stat","lstat","fstat","newfstatat","statx","access",
  "readlink","readlinkat","lseek","getcwd","getdents64","fcntl","dup","dup2","dup3","ioctl","pipe","pipe2",
  "mmap","mprotect","brk","munmap","arch_prctl","prlimit64","getrandom","rseq","futex",
  "rt_sigaction","rt_sigprocmask","rt_sigsuspend","rt_sigreturn","sigaltstack","set_tid_address","set_robust_list",
  "execve","clone","clone3","vfork","fork","wait4","exit","exit_group","getpid","getppid","getpgrp",
  "getuid","getgid","geteuid","getegid","getgroups","uname","mkdir","mkdirat","mount","umount2"
]}]}
EOF
    timeout 45 docker run --rm --network=none --cap-drop=ALL \
        --security-opt seccomp=/tmp/fuse.json local/busybox:demo sh -ec '
        exec 3<>/dev/fuse
        /bin/busybox mkdir /tmp/guest
        /bin/busybox mount -i -t fuse -o fd=3,rootmode=40000,user_id=0,group_id=0 demo /tmp/guest
        exchange() {
            expected=$1
            id=$2
            /bin/busybox dd bs=8192 count=1 of=/tmp/frame <&3 2>/dev/null
            set -- $(/bin/busybox od -An -tu4 -N16 /tmp/frame)
            echo "FUSE request $2 id $3"
            test "$2" = "$expected"
            test "$3" = "$id"
            /bin/busybox dd bs=8192 count=1 if="/fuse-probe/$id" >&3 2>/dev/null
        }
        exchange 26 1
        /bin/busybox head -c 5 /tmp/guest/data > /tmp/result &
        reader=$!
        exchange 1 2
        exchange 14 3
        exchange 3 4
        exchange 15 5
        exchange 25 6
        # FLUSH completes close. Reap the reader before the next shell
        # redirection so SIGCHLD cannot interrupt opening /dev/null.
        wait "$reader"
        exchange 18 7
        test "$(/bin/busybox cat /tmp/result)" = hello
        exec 3>&-
        echo "guest FUSE file read passed"'
    docker ps -aq >/tmp/tasks
    [ ! -s /tmp/tasks ]
    echo 'Docker checks passed'
)
if [ "$?" != 0 ]; then tail -20 /tmp/daemon.log; fi
poweroff -f
"""


def fuse_probe(folder):
    """Replies for one file read by BusyBox. No guest compiler or libfuse."""
    folder.mkdir()
    init = bytearray(64)
    struct.pack_into("<IIIIHHI", init, 0, 7, 31, 4096, 0, 0, 0, 4096)
    entry = bytearray(128)
    struct.pack_into("<Q", entry, 0, 2)
    struct.pack_into("<QQ", entry, 40, 2, 5)
    struct.pack_into("<II", entry, 100, 0o100444, 1)
    attr = bytes(16) + entry[40:]
    replies = [init, entry, struct.pack("<QII", 42, 0, 0), attr, b"hello", b"", b""]
    for i, body in enumerate(replies, 1):
        (folder / str(i)).write_bytes(struct.pack("<IiQ", 16 + len(body), 0, i) + body)


def build_image(args, tmp):
    root = linux_vm.root_tree(args, tmp)
    fuse_probe(root / "etc/fuse-probe")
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
