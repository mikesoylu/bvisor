"""Common initramfs and QEMU runner for disposable Linux tests."""
import argparse
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


INIT = r"""#!/bin/sh
[ "$$" = 1 ] || exit 1
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
# pivot_root in the runtime requires a regular mount for the VM root.
if [ "$0" = /init ]; then
    /bin/busybox mkdir /new_root
    /bin/busybox mount -t tmpfs tmpfs /new_root
    /bin/busybox cp -a /bin /dev /lib /lib64 /proc /sys /usr /sbin /tmp /work /run /root /etc /state /new_root/
    /bin/busybox cp -p /init /new_root/start
    exec /bin/busybox switch_root /new_root /start
fi

/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t tmpfs -o mode=700 tmpfs /state
mount -t tmpfs tmpfs /work
mount -t cgroup2 none /sys/fs/cgroup
exec </dev/console >/dev/console 2>&1

"""


def root_tree(args, tmp):
    root = tmp / "root"
    for directory in ("bin", "dev", "lib/x86_64-linux-gnu", "lib64", "proc", "sys", "usr/bin",
                      "sbin", "tmp", "work", "run", "root", "etc", "state"):
        (root / directory).mkdir(parents=True)
    shutil.copy(args.busybox, root / "bin/busybox")
    (root / "bin/sh").symlink_to("busybox")
    for lib in ("lib/x86_64-linux-gnu/libc.so.6", "lib64/ld-linux-x86-64.so.2"):
        shutil.copy("/" + lib, root / lib)
    return root


def pack_image(root, tmp, init):
    (root / "init").write_text(init)
    (root / "init").chmod(0o755)
    names = b"".join(os.fsencode(p.relative_to(root)) + b"\0" for p in sorted(root.rglob("*")))
    image = tmp / "init.gz"
    packed = subprocess.run(["cpio", "--quiet", "--null", "-o", "--format=newc", "--owner=0:0"], input=names,
                            check=True, cwd=root, stdout=subprocess.PIPE, timeout=45)
    image.write_bytes(gzip.compress(packed.stdout, compresslevel=1))
    return image


def parser_for(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--kernel", default="/boot/vmlinuz-" + os.uname().release)
    parser.add_argument("--runtime", type=Path, default=Path("./runb"))
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--busybox", default="/usr/bin/busybox", help="static x86-64 BusyBox")
    parser.add_argument("--bios")
    parser.add_argument("--firmware-dir")
    return parser


def boot(args, image, memory="768M", timeout=150):
    cmd = [args.qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "2", "-m", memory,
           "-display", "none", "-no-reboot", "-nodefaults", "-monitor", "none",
           "-serial", "stdio", "-nic", "none", "-kernel", args.kernel, "-initrd", image,
           "-append", "console=ttyS0 rdinit=/init quiet panic=1 loglevel=3 random.trust_cpu=on"]
    if args.bios:
        cmd.extend(["-bios", args.bios])
    if args.firmware_dir:
        cmd.extend(["-L", args.firmware_dir])
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                timeout=timeout, check=True, text=True, errors="replace")
    except subprocess.TimeoutExpired as exc:
        print((exc.stdout or b"").decode(errors="replace"), end="")
        raise
    print(result.stdout, end="")
    return result.stdout.splitlines()
