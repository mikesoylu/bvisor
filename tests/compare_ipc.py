"""Compare runb credentials and IPC to runsc, or private IPC to an isolated Linux namespace."""

import argparse
import inspect
import json
from pathlib import Path
import subprocess
import tempfile

from compare import fixture


def observe_guest(ipc_only=False, *, session=True):
    import ctypes as c
    import errno
    import json
    import os
    import socket
    import struct

    libc = c.CDLL(None, use_errno=True)
    libc.shmat.restype = c.c_void_p
    results = {}

    def result(rc):
        return errno.errorcode.get(c.get_errno(), "unknown") if rc == -1 else rc

    def record(name, rc):
        results[name] = result(rc)
        return rc >= 0

    def indexed(name, expected, rc):
        results[name] = rc == expected if rc >= 0 else result(rc)

    def fork_and_wait(action):
        child = os.fork()
        if not child:
            os._exit(0 if action() else 1)
        return os.waitpid(child, 0)[1]

    if not ipc_only:
        def isolated(name, action):
            # Changing IDs or dropping capabilities in this child must not
            # affect any subsequent comparison in the base guest.
            r, w = os.pipe()
            child = os.fork()
            if not child:
                os.close(r)
                os.write(w, json.dumps(action()).encode())
                os._exit(0)
            os.close(w)
            value = os.read(r, 1024)
            os.close(r)
            status = os.waitpid(child, 0)[1]
            results[name] = json.loads(value) if value and not status else {"child status": status}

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
        record("setuid self", libc.setuid(os.getuid()))
        record("setgid self", libc.setgid(os.getgid()))
        record("setreuid unchanged", libc.setreuid(-1, -1))
        record("setregid unchanged", libc.setregid(-1, -1))
        isolated("setresuid different", lambda: result(libc.setresuid(-1, 123 if os.getuid() == 0 else 0, -1)))
        isolated("setresgid different", lambda: result(libc.setresgid(-1, 456 if os.getgid() == 0 else 0, -1)))
        isolated("setgroups one", lambda: result(libc.setgroups(1, (c.c_uint32 * 1)(456))))
        record("no new privileges", libc.prctl(39, 0, 0, 0, 0))
        record("get keepcaps", libc.prctl(7, 0, 0, 0, 0))
        isolated("clear keepcaps", lambda: result(libc.prctl(8, 0, 0, 0, 0)))

        def keep_caps():
            # Keep securebits themselves in the separate observation below.
            # Compare the bit actually controlled by PR_SET_KEEPCAPS here.
            outcome = result(libc.prctl(8, 1, 0, 0, 0))
            active = result(libc.prctl(7, 0, 0, 0, 0))
            secure = result(libc.prctl(27, 0, 0, 0, 0))
            inherited = fork_and_wait(lambda: libc.prctl(7, 0, 0, 0, 0) == 1)
            cleared = result(libc.prctl(8, 0, 0, 0, 0))
            return [outcome, active, secure & 16 if isinstance(secure, int) else secure,
                    inherited, cleared, result(libc.prctl(7, 0, 0, 0, 0))]

        isolated("keepcaps set, inherit and clear", keep_caps)
        record("securebits", libc.prctl(27, 0, 0, 0, 0))
        header = (c.c_uint32 * 2)()
        record("capget version discovery", libc.syscall(125, header, None))
        results["capability version"] = header[0]
        for version in (0x19980330, 0x20071026, 0x20080522):
            header[0] = version
            caps = (c.c_uint32 * 6)()
            rc = libc.syscall(125, header, caps)
            results[f"capget {version:x}"] = list(caps) if rc == 0 else result(rc)
        record("capset empty", libc.syscall(126, header, (c.c_uint32 * 6)()))
        header[1] = os.getpid()
        record("capget own TID", libc.syscall(125, header, caps))
        header[1] = 0x7fffffff
        record("capget absent task", libc.syscall(125, header, caps))
        header[1] = 0
        isolated("capset unprivileged SETUID",
                 lambda: result(libc.syscall(126, header, (c.c_uint32 * 6)(128, 128))))
        for index, field in enumerate(("effective", "permitted", "inheritable")):
            for label, value in (("undefined", 0xfffffe00), ("CAP_CHECKPOINT_RESTORE", 0x100)):
                words = (c.c_uint32 * 6)()
                words[index + 3] = value
                isolated(f"capset {field} {label}", lambda: result(libc.syscall(126, header, words)))
        record("bounding CAP_SETUID", libc.prctl(23, 7, 0, 0, 0))
        record("ambient CAP_SETUID", libc.prctl(47, 1, 7, 0, 0))
        record("ambient clear", libc.prctl(47, 4, 0, 0, 0))

        def identity(data):
            pid, uid, gid = struct.unpack("=iII", data)
            return [pid == os.getpid(), uid, gid]

        try:
            a, b = socket.socketpair(type=socket.SOCK_DGRAM)
            with a, b:
                results["peer credentials"] = identity(b.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                b.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                a.send(b"credentials")
                _, ancillary, _, _ = b.recvmsg(32, socket.CMSG_SPACE(12))
                results["message credentials"] = [identity(data) for level, kind, data in ancillary
                                                  if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS]
        except OSError as error:
            results["message credentials"] = errno.errorcode[error.errno]

    # Session keyrings are virtual in both runtimes. Only compare
    # those inside runb and runsc, separately from the Linux baseline.
    if not ipc_only and session:
        serial = libc.syscall(250, 1, b"ipc-test")
        results["session ring"] = True if serial > 0 else result(serial)
        if serial > 0:
            buf = c.create_string_buffer(128)
            if record("ring description size", libc.syscall(250, 6, serial, buf, 128)):
                results["ring description"] = buf.value.decode()
            record("ring read", libc.syscall(250, 11, serial, None, 0))
            results["ring join by name"] = libc.syscall(250, 1, b"ipc-test") == serial
            results["ring inherited"] = fork_and_wait(lambda: libc.syscall(250, 0, -3, 0) == serial)
            record("ring owner permissions", libc.syscall(250, 5, serial, 0x3f3f0000))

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
                results["message sender"] = struct.unpack_from("=I", buf, 96)[0] == os.getpid()
                struct.pack_into("=I", buf, 20, 0o640)
                struct.pack_into("=Q", buf, 88, 512)
                record("msgctl IPC_SET", libc.msgctl(queue, 1, buf))
                if libc.msgctl(queue, 2, buf) == 0:
                    results["message changed mode"] = struct.unpack_from("=I", buf, 20)[0]
                    results["message changed limit"] = struct.unpack_from("=Q", buf, 88)[0]
            record("msgget exclusive", libc.msgget(key, 0o3600))
            indexed("msgctl MSG_STAT_ANY", queue, libc.msgctl(0, 13, buf))
            record("msgctl MSG_INFO", libc.msgctl(0, 12, buf))
            record("msgrcv MSG_COPY", libc.msgrcv(queue, buf, 16, 0, 2048 | 16384))
            record("msgrcv short buffer", libc.msgrcv(queue, buf, 1, 2, 2048))
            if record("msgrcv", libc.msgrcv(queue, buf, 16, 2, 2048)):
                results["message bytes"] = buf.raw[:13].hex()
            record("msgsnd empty", libc.msgsnd(queue, packet, 0, 2048))
            record("msgrcv negative selector", libc.msgrcv(queue, buf, 0, c.c_long(-2), 2048))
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
                struct.pack_into("=I", buf, 20, 0o640)
                record("semctl IPC_SET", libc.semctl(sem, 0, 1, buf))
            record("semget larger", libc.semget(key, 2, 0o600))
            record("semctl SEM_INFO", libc.semctl(0, 0, 19, buf))
            indexed("semctl SEM_STAT_ANY", sem, libc.semctl(0, 0, 20, buf))
            record("semctl SETALL", libc.semctl(sem, 0, 17, struct.pack("=H", 7)))
            if record("semctl GETALL", libc.semctl(sem, 0, 13, buf)):
                results["semaphore array"] = struct.unpack_from("=H", buf)[0]
            record("semctl SETVAL", libc.semctl(sem, 0, 16, 3))
            record("semop", libc.semop(sem, struct.pack("=HhH", 0, -1, 2048), 1))
            results["semctl GETPID"] = libc.semctl(sem, 0, 11) == os.getpid()
            record("semctl GETNCNT", libc.semctl(sem, 0, 14))
            record("semctl GETZCNT", libc.semctl(sem, 0, 15))
            record("semtimedop deadline", libc.semtimedop(sem, struct.pack("=HhH", 0, 0, 0),
                                                         1, (c.c_long * 2)(0, 0)))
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
            struct.pack_into("=I", buf, 20, 0o640)
            record("shmctl IPC_SET", libc.shmctl(segment, 1, buf))
        record("shmget larger", libc.shmget(key, 8193, 0o600))
        record("shmctl SHM_INFO", libc.shmctl(0, 14, buf))
        indexed("shmctl SHM_STAT_ANY", segment, libc.shmctl(0, 15, buf))
        base = libc.shmat(segment, None, 0)
        if base in (None, c.c_void_p(-1).value):
            results["shmat"] = result(-1)
            libc.shmctl(segment, 0, None)
        else:
            results["shmat"] = "attached"
            byte = c.c_ubyte.from_address(base + 4096)
            byte.value = 67
            results["shmat child exit"] = fork_and_wait(lambda: byte.value == 67)
            if record("shmctl attached", libc.shmctl(segment, 2, buf)):
                results["attachment count"] = struct.unpack_from("=Q", buf, 88)[0]
                results["segment changed mode"] = struct.unpack_from("=I", buf, 20)[0]
            record("shmctl IPC_RMID", libc.shmctl(segment, 0, None))
            results["data after IPC_RMID"] = byte.value
            if record("shmctl removed", libc.shmctl(segment, 2, buf)):
                results["key cleared"] = struct.unpack_from("=I", buf)[0] == 0
                results["segment marked"] = bool(struct.unpack_from("=I", buf, 20)[0] & 0o1000)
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


def guest_source(observer, ipc_only):
    return inspect.getsource(observer) + f"\n{observer.__name__}(ipc_only={ipc_only!r})\n"


def probe(runtime, platform, nofile, nonroot, ipc_only=False, *, observer=observe_guest):
    with tempfile.TemporaryDirectory(prefix="rb-ipc-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        if nonroot:
            config["process"]["user"] = {"uid": 123, "gid": 456}
        config["process"]["rlimits"] = [{"type": "RLIMIT_NOFILE", "soft": nofile, "hard": 1024}]
        program = guest_source(observer, ipc_only)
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


def linux_probe(nofile, nonroot, *, observer=observe_guest, credentials=False):
    """Use a disposable namespace. Credential comparisons also match the launcher's single-ID policy."""
    uid, gid = (123, 456) if nonroot else (0, 0)
    ipc = Path("/proc/self/ns/ipc").stat().st_ino
    setup, drop = [], []
    program_body = guest_source(observer, True)
    if credentials:
        if observer != observe_guest:
            raise ValueError("credentials require the credential probe")
        program_body = inspect.getsource(observer) + "\nobserve_guest(session=False)\n"
        # Keep only namespace privileges for setpriv to configure the
        # locked NOROOT bit. Drop every capability before the probe.
        setup = ["--keep-caps"]
        drop = ["setpriv", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
                "--securebits=+noroot,+noroot_locked", "--no-new-privs"]
    program = f"""
import os, resource
if os.stat("/proc/self/ns/ipc").st_ino == {ipc} or (os.getuid(), os.getgid()) != ({uid}, {gid}):
    raise RuntimeError("expected a private Linux IPC namespace and mapped caller")
resource.setrlimit(resource.RLIMIT_NOFILE, ({nofile}, 1024))
if {credentials}:
    with open("/proc/self/status") as source:
        fields = dict(line.rstrip().split(":", 1) for line in source if ":" in line)
    if any(int(fields["Cap" + key], 16) for key in ("Inh", "Prm", "Eff", "Bnd", "Amb")) or int(fields["NoNewPrivs"]) != 1:
        raise RuntimeError("expected a capability-free Linux baseline")
{program_body}
"""
    completed = subprocess.run(
        ["unshare", "--user", f"--map-user={uid}", f"--map-group={gid}", "--ipc", "--pid",
         "--fork", "--kill-child=SIGKILL", "--mount", "--mount-proc", *setup, "--",
         *drop, "/usr/bin/python3", "-ISB", "-c", program],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=20, check=True,
    )
    return json.loads(completed.stdout)


def linux_expectations(nonroot):
    # Check the names and values as well as comparing the two guests. Two
    # identical early failures (for example, msgget) must not count as parity.
    uid, gid = (123, 456) if nonroot else (0, 0)
    owner = [424264, uid, gid, uid, gid, 0o600]
    return {
        "msgget": "created", "msgget exclusive": "EEXIST", "msgsnd": 0, "msgsnd empty": 0,
        "msgctl IPC_STAT": 0, "msgctl IPC_SET": 0, "msgctl IPC_RMID": 0,
        "msgctl MSG_INFO": 0, "msgctl MSG_STAT_ANY": True, "message owner": owner,
        "message bytes and count": [5, 1], "message sender": True,
        "message changed mode": 0o640, "message changed limit": 512,
        "msgrcv": 5, "msgrcv MSG_COPY": 5, "msgrcv short buffer": "E2BIG",
        "msgrcv negative selector": 0, "msgrcv empty": "ENOMSG",
        "message bytes": "020000000000000068656c6c6f",

        "semget": "created", "semget larger": "EINVAL", "semaphore owner": owner,
        "semaphore count": 1, "semaphore array": 7, "semop": 0, "semtimedop deadline": "EAGAIN",
        "semctl IPC_STAT": 0, "semctl IPC_SET": 0, "semctl IPC_RMID": 0, "semctl SEM_INFO": 0,
        "semctl SEM_STAT_ANY": True, "semctl SETALL": 0, "semctl GETALL": 0, "semctl SETVAL": 0,
        "semctl GETPID": True, "semctl GETNCNT": 0, "semctl GETZCNT": 0,
        "SEM_UNDO child exit": 0, "value after SEM_UNDO": 2,

        "shmget": "created", "shmget larger": "EINVAL", "segment owner": owner,
        "segment size": 4097, "segment changed mode": 0o640, "segment marked": True,
        "shmctl IPC_STAT": 0, "shmctl IPC_SET": 0, "shmctl IPC_RMID": 0, "shmctl SHM_INFO": 0,
        "shmctl SHM_STAT_ANY": True, "shmctl attached": 0, "shmctl removed": 0,
        "created by caller": True, "shmat": "attached", "shmat child exit": 0,
        "attachment count": 1, "key cleared": True, "key after IPC_RMID": "ENOENT",
        "data after IPC_RMID": 67, "shmdt": 0,

        "mq_open": "created", "mq_getattr": 0, "queue attributes": [2048, 2, 16, 0],
        "mq_notify SIGEV_NONE": 0, "mq_send": 0, "mq_receive": 5, "mq_receive empty": "EAGAIN",
        "mq data": ["68656c6c6f", 7], "mq_unlink": 0,
    }


def check_linux_baseline(left, right, args):
    linux = linux_expectations(args.nonroot)
    runb = dict(linux)
    if args.platform == "notify":
        # Registration requires tracked closes, exec and exit. Keep the difference
        # visible in the comparison, and make --strict fail on it as usual.
        runb["mq_notify SIGEV_NONE"] = "EPERM"
    errors = 0
    for target, actual, expected in [("Linux", right, linux), ("runb", left, runb)]:
        for name in sorted(actual.keys() | expected.keys()):
            if name not in actual or name not in expected or json.dumps(actual[name]) != json.dumps(expected[name]):
                print("UNEXPECTED", target, name, actual.get(name), "expected", expected.get(name))
                errors += 1
    if errors:
        raise SystemExit(f"{errors} unexpected IPC observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--runsc", default="runsc")
    reference.add_argument("--linux", action="store_true",
                           help="check only IPC against Linux in fresh namespaces and a fixed baseline")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"], help="runb backend")
    parser.add_argument("--nofile", type=int, choices=[512, 1024], default=512,
                        help="use 512 for all-slot FUSE or 1024 for reserved FUSE descriptors")
    parser.add_argument("--nonroot", action="store_true", help="run the guest as UID 123 and GID 456")
    parser.add_argument("--strict", action="store_true", help="fail if any result differs")
    args = parser.parse_args()
    for runtime in ([args.runtime] if args.linux else [args.runtime, args.runsc]):
        print(subprocess.check_output([runtime, "--version"], text=True).splitlines()[0], flush=True)
    left = probe(args.runtime, args.platform, args.nofile, args.nonroot, ipc_only=args.linux)
    if args.linux:
        print("Linux", Path("/proc/sys/kernel/osrelease").read_text().strip(), flush=True)
        right = linux_probe(args.nofile, args.nonroot)
    else:
        right = probe(args.runsc, None, args.nofile, args.nonroot)
    names = sorted(left.keys() | right.keys())
    matched = 0
    for name in names:
        if name in left and name in right and left[name] == right[name]:
            print("match", name, left[name])
            matched += 1
        else:
            print("DIFFERENCE", name, left.get(name), "vs", right.get(name))
    print(f"{matched}/{len(names)} matching observations")
    if args.linux:
        check_linux_baseline(left, right, args)
    if args.strict and matched != len(names):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
