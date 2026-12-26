"""Compare credentials and private IPC in two disposable rootless OCI guests."""

import argparse
import inspect
import json
from pathlib import Path
import subprocess
import tempfile

from compare import fixture


def observe_guest():
    import ctypes as c
    import errno
    import json
    import os
    import struct

    libc = c.CDLL(None, use_errno=True)
    libc.shmat.restype = c.c_void_p
    results = {}

    def result(rc):
        return errno.errorcode.get(c.get_errno(), "unknown") if rc == -1 else rc

    def record(name, rc):
        results[name] = result(rc)
        return rc >= 0

    def fork_and_wait(action):
        child = os.fork()
        if not child:
            os._exit(0 if action() else 1)
        return os.waitpid(child, 0)[1]

    results["uid"] = os.getresuid()
    results["gid"] = os.getresgid()
    results["groups"] = os.getgroups()
    with open("/proc/self/status", encoding="ascii") as status:
        lines = dict(line.rstrip("\n").split(":", 1) for line in status if ":" in line)
    for name, field in (("uid", "Uid"), ("gid", "Gid"), ("groups", "Groups")):
        reported = [int(part) for part in lines.get(field, "").split()]
        actual = reported if name == "groups" else reported[:3]
        results[name + " matches proc"] = field in lines and list(results[name]) == actual
    record("getgroups invalid size", libc.getgroups(-1, None))
    record("setresuid", libc.setresuid(-1, os.geteuid(), -1))
    record("setresgid", libc.setresgid(-1, os.getegid(), -1))
    record("filesystem UID", libc.setfsuid(-1))
    record("filesystem GID", libc.setfsgid(-1))
    record("setgroups empty", libc.setgroups(0, None))
    header = (c.c_uint32 * 2)()
    record("capget version discovery", libc.syscall(125, header, None))
    results["capability version"] = header[0]
    for version in (0x19980330, 0x20071026, 0x20080522):
        header[0] = version
        caps = (c.c_uint32 * 6)()
        rc = libc.syscall(125, header, caps)
        results[f"capget {version:x}"] = list(caps) if rc == 0 else result(rc)
    record("capset empty", libc.syscall(126, header, (c.c_uint32 * 6)()))
    record("bounding CAP_SETUID", libc.prctl(23, 7, 0, 0, 0))
    record("ambient CAP_SETUID", libc.prctl(47, 1, 7, 0, 0))

    serial = libc.syscall(250, 1, b"ipc-test")
    results["session ring"] = True if serial > 0 else result(serial)
    if serial > 0:
        buf = c.create_string_buffer(128)
        if record("ring description size", libc.syscall(250, 6, serial, buf, 128)):
            results["ring description"] = buf.value.decode()
        record("ring read", libc.syscall(250, 11, serial, None, 0))

    # Compare observable metadata, excluding unstable identifiers and times.
    key = 424264
    queue = libc.msgget(key, 0o3600)
    results["msgget"] = "created" if queue >= 0 else result(queue)
    if queue >= 0:
        try:
            buf = c.create_string_buffer(120)
            packet = struct.pack("=q", 2) + b"hello"
            record("msgsnd", libc.msgsnd(queue, packet, 5, 2048))
            if record("msgctl IPC_STAT", libc.msgctl(queue, 2, buf)):
                results["message owner"] = struct.unpack_from("=6I", buf)
                results["message bytes and count"] = struct.unpack_from("=QQ", buf, 72)
            record("msgrcv MSG_COPY", libc.msgrcv(queue, buf, 16, 0, 2048 | 16384))
            if record("msgrcv", libc.msgrcv(queue, buf, 16, 2, 2048)):
                results["message bytes"] = buf.raw[:13].hex()
            record("msgrcv empty", libc.msgrcv(queue, buf, 16, 0, 2048))
        finally:
            record("msgctl IPC_RMID", libc.msgctl(queue, 0, None))

    sem = libc.semget(key, 1, 0o3600)
    results["semget"] = "created" if sem >= 0 else result(sem)
    if sem >= 0:
        try:
            buf = c.create_string_buffer(104)
            if record("semctl IPC_STAT", libc.semctl(sem, 0, 2, buf)):
                results["semaphore owner"] = struct.unpack_from("=6I", buf)
                results["semaphore count"] = struct.unpack_from("=Q", buf, 80)[0]
            record("semctl SETVAL", libc.semctl(sem, 0, 16, 3))
            record("semop", libc.semop(sem, struct.pack("=HhH", 0, -1, 2048), 1))
            op = struct.pack("=HhH", 0, 1, 4096)
            results["SEM_UNDO child exit"] = fork_and_wait(lambda: libc.semop(sem, op, 1) == 0)
            record("value after SEM_UNDO", libc.semctl(sem, 0, 12))
        finally:
            record("semctl IPC_RMID", libc.semctl(sem, 0, 0))

    segment = libc.shmget(key, 4097, 0o3600)
    results["shmget"] = "created" if segment >= 0 else result(segment)
    if segment >= 0:
        buf = c.create_string_buffer(112)
        if record("shmctl IPC_STAT", libc.shmctl(segment, 2, buf)):
            results["segment owner"] = struct.unpack_from("=6I", buf)
            results["segment size"] = struct.unpack_from("=Q", buf, 48)[0]
            results["created by caller"] = struct.unpack_from("=I", buf, 80)[0] == os.getpid()
        base = libc.shmat(segment, None, 0)
        if base in (None, c.c_void_p(-1).value):
            results["shmat"] = result(-1)
            libc.shmctl(segment, 0, None)
        else:
            results["shmat"] = "attached"
            byte = c.c_ubyte.from_address(base + 4096)
            byte.value = 67
            results["shmat child exit"] = fork_and_wait(lambda: byte.value == 67)
            record("shmctl IPC_RMID", libc.shmctl(segment, 0, None))
            results["data after IPC_RMID"] = byte.value
            record("key after IPC_RMID", libc.shmget(key, 0, 0))
            record("shmdt", libc.shmdt(c.c_void_p(base)))

    attrs = struct.pack("=8q", 0, 2, 16, 0, 0, 0, 0, 0)
    name = b"ipc-test"
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NONBLOCK
    fd = libc.syscall(240, name, flags, 0o600, attrs)
    results["mq_open"] = "created" if fd >= 0 else result(fd)
    if fd >= 0:
        try:
            buf = c.create_string_buffer(64)
            if record("mq_getattr", libc.syscall(245, fd, None, buf)):
                results["queue attributes"] = struct.unpack_from("=4q", buf)
            # SIGEV_NONE asks only for registration, never signal delivery.
            event = struct.pack("=Qii48x", 0, 0, 1)
            record("mq_notify SIGEV_NONE", libc.syscall(244, fd, event))
            record("mq_send", libc.syscall(242, fd, b"hello", 5, 7, None))
            priority = c.c_uint()
            if record("mq_receive", libc.syscall(243, fd, buf, 16, c.byref(priority), None)):
                results["mq data"] = [buf.raw[:5].hex(), priority.value]
            record("mq_receive empty", libc.syscall(243, fd, buf, 16, None, None))
        finally:
            record("mq_unlink", libc.syscall(241, name))
            os.close(fd)

    print(json.dumps(results, sort_keys=True))


def probe(runtime, platform):
    with tempfile.TemporaryDirectory(prefix="rb-ipc-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        program = inspect.getsource(observe_guest) + "\nobserve_guest()\n"
        config["process"]["args"] = ["/usr/bin/python3", "-ISB", "-c", program]
        (bundle / "config.json").write_text(json.dumps(config))
        state = base / "state"
        state.mkdir(mode=0o700)
        args = [runtime, "--rootless", "--network=none", "--ignore-cgroups", f"--root={state}"]
        if platform:
            args.append(f"--platform={platform}")
        completed = subprocess.run(
            args + ["run", "--bundle", str(bundle), "ipc-probe"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=20, check=True,
        )
        return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"], help="runb backend")
    parser.add_argument("--strict", action="store_true", help="fail if any result differs")
    args = parser.parse_args()
    for runtime in (args.runtime, args.runsc):
        print(subprocess.check_output([runtime, "--version"], text=True).splitlines()[0], flush=True)
    left = probe(args.runtime, args.platform)
    right = probe(args.runsc, None)
    names = sorted(left.keys() | right.keys())
    matched = 0
    for name in names:
        if name in left and name in right and left[name] == right[name]:
            print("match", name, left[name])
            matched += 1
        else:
            print("DIFFERENCE", name, left.get(name), "vs", right.get(name))
    print(f"{matched}/{len(names)} matching observations")
    if args.strict and matched != len(names):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
