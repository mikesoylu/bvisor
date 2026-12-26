"""Compare Linux System V rights, queue ordering and semaphore updates."""
import argparse
from compare_ipc import linux_probe, probe


def observe_guest(ipc_only=True):
    import ctypes as c
    import errno
    import json
    import os
    import struct

    lib = c.CDLL(None, use_errno=True)
    lib.syscall.restype = c.c_long
    checks = {}

    # Unshare gives the Linux reference root capabilities inside its
    # new namespace. Run each subject with the same empty effective
    # sets so CAP_IPC_OWNER cannot override the tested modes.
    head = (c.c_uint32 * 2)(0x20080522, 0)
    mask = c.c_uint32 * 6
    assert lib.syscall(126, head, mask()) == 0
    caps = mask()
    assert lib.syscall(125, head, caps) == 0 and not any(caps)

    def result(rc):
        return rc if rc >= 0 else errno.errorcode.get(c.get_errno(), "unknown")

    def record(key, rc):
        checks[key] = result(rc)

    sem = lib.semget(0, 3, 0o600)
    assert sem >= 0
    try:
        def ctl(index, cmd, arg=0):
            return lib.syscall(66, sem, index, cmd, arg)

        def values(key, n=3):
            array = (c.c_ushort * n)()
            record(key + " result", ctl(0, 13, array))
            checks[key + " values"] = list(array)

        def operations(key, *ops):
            data = b"".join(struct.pack("=HhH", i, value, flags | 2048) for i, value, flags in ops)
            record(key, lib.syscall(65, sem, data, len(ops)))

        values("initial")
        record("SETALL", ctl(0, 17, (c.c_ushort * 3)(2, 3, 0)))
        values("after SETALL")
        record("SETVAL range", ctl(1, 16, 32768))
        record("SETALL range", ctl(0, 17, (c.c_ushort * 3)(7, 32768, 3)))
        values("after refused updates")
        operations("atomic repeated index", (0, -2, 0), (0, 0, 0), (0, 4, 0))
        operations("atomic failed prefix", (1, 1, 0), (0, -5, 0))
        operations("invalid semaphore", (1, 1, 0), (3, 0, 0))
        operations("zero operation", (2, 0, 0))
        values("after batches")
        checks["zero operation last PID"] = ctl(2, 11) == os.getpid()
        record("semop zero count", lib.syscall(65, sem, b"", 0))
        record("semop count too large", lib.syscall(65, sem, bytes(501 * 6), 501))
        zero = struct.pack("=HhH", 2, 0, 2048)
        for size in [0, 1, 501]:
            # semop and semtimedop take a 32-bit unsigned count on amd64.
            count = c.c_ulong((1 << 32) | size)
            batch = zero * max(1, size)
            record(f"semop count {size} with upper bits", lib.syscall(65, sem, batch, count))
            record(f"semtimedop count {size} with upper bits",
                   lib.syscall(220, sem, batch, count, (c.c_long * 2)(0, 0)))
        record("semtimedop invalid deadline", lib.syscall(220, sem, zero, 1, (c.c_long * 2)(0, 10**9)))
        for flags in [0x40000, 0x40200, 0x40400, 0x40600]:
            record(f"unshare {flags:#x}", lib.unshare(flags))
        data = c.create_string_buffer(104)
        record("semaphore permissions", ctl(0, 2, data))
        struct.pack_into("=I", data, 20, 0o400)
        record("semaphore set read only", ctl(0, 1, data))
        record("read only SETVAL", ctl(1, 16, 7))
        operations("read only zero", (2, 0, 0))
        operations("read only alter", (2, 1, 0))
        values("read only")
        for cmd in [11, 12, 14, 15, 16]:
            record(f"read only index {cmd}", ctl(3, cmd))
        struct.pack_into("=I", data, 20, 0o200)
        record("semaphore set write only", ctl(0, 1, data))
        record("write only GETVAL", ctl(2, 12))
        for cmd in [11, 12, 14, 15, 16]:
            record(f"write only index {cmd}", ctl(3, cmd))
        operations("write only zero", (2, 0, 0))
        operations("write only alter", (2, 1, 0))
        operations("write only mix", (2, -1, 0), (2, 0, 0))
    finally:
        assert lib.semctl(sem, 0, 0) == 0

    msg = lib.msgget(0, 0o600)
    assert msg >= 0
    try:
        def send(kind, body):
            return lib.msgsnd(msg, struct.pack("=q", kind) + body, len(body), 2048)

        def receive(label, selector, flags=0, size=16):
            buf = c.create_string_buffer(size + 8)
            rc = lib.msgrcv(msg, buf, size, c.c_long(selector), flags | 2048)
            checks[label] = result(rc) if rc < 0 else [struct.unpack_from("=q", buf)[0], buf.raw[8:8+rc].hex()]

        record("send zero type", send(0, b"empty"))
        record("send negative type", send(-1, b"empty"))
        for i, kind in enumerate([5, 3, 5, 1, 3, 5, 9, 1, 4]):
            assert send(kind, bytes([i])) == 0
        receive("earliest exact", 3)
        receive("earliest least", -4)
        receive("earliest other", 5, 8192)
        receive("copy front", 0, 16384)
        receive("copy after removal", 2, 16384)
        receive("least again", -10)
        receive("earliest after selective", 0)
        for i in range(5):
            receive(f"drain {i}", 0)
        assert send(2, b"abcdef") == 0
        receive("copy short", 0, 16384, 3)
        receive("copy truncate", 0, 16384 | 4096, 3)
        receive("short", 2, 0, 3)
        receive("truncate", 2, 4096, 3)
        receive("after truncation", 0)
        data = c.create_string_buffer(120)
        record("message permissions", lib.msgctl(msg, 2, data))
        struct.pack_into("=Q", data, 88, 2)
        record("limit two", lib.msgctl(msg, 1, data))
        record("send at limit", send(1, b"ab"))
        record("send zero length", send(1, b""))
        record("empty message at count limit", send(2, b""))
        receive("first at limit", 0)
        receive("second at limit", 0)
        struct.pack_into("=I", data, 20, 0o400)
        record("queue set read only", lib.msgctl(msg, 1, data))
        record("read only send", send(3, b"x"))
        receive("read only receive", 3)
        struct.pack_into("=I", data, 20, 0o200)
        record("queue set write only", lib.msgctl(msg, 1, data))
        record("write only send", send(3, b"x"))
        receive("write only receive", 3)
    finally:
        assert lib.msgctl(msg, 0, None) == 0

    lib.shmat.restype = c.c_void_p
    lib.shmdt.argtypes = [c.c_void_p]
    failed = c.c_void_p(-1).value
    key = 0x42561
    shm = lib.shmget(key, 4097, 0o1600)
    assert shm >= 0
    data = c.create_string_buffer(112)

    def dump(label):
        rc = lib.shmctl(shm, 2, data)
        record(label + " IPC_STAT", rc)
        if rc:
            return
        creator, last, count = struct.unpack_from("=iiQ", data, 80)
        checks[label + " shape"] = [
            struct.unpack_from("=I", data)[0] == key,
            struct.unpack_from("=I", data, 20)[0],
            struct.unpack_from("=Q", data, 48)[0],
            creator == os.getpid(), last == os.getpid(), count,
        ]

    def attach(label, mode):
        ptr = lib.shmat(shm, None, mode)
        checks[label] = result(-1) if ptr == failed else 0
        return ptr

    def drop(label, ptr):
        if ptr != failed:
            record(label, lib.shmdt(ptr))

    def mode(value):
        struct.pack_into("=I", data, 20, value)
        record(f"set shmem {value:o}", lib.shmctl(shm, 1, data))

    try:
        dump("created")
        checks["shmem keyed"] = lib.shmget(key, 0, 0) == shm
        record("shmem exclusive", lib.shmget(key, 1, 0o3600))
        record("shmem larger", lib.shmget(key, 4098, 0o600))
        ptr = attach("writable attachment", 0)
        assert ptr != failed
        c.memmove(ptr, b"queue", 5)
        dump("writable")
        alias = attach("read attachment", 4096)
        if alias != failed:
            checks["shared bytes"] = c.string_at(alias, 5) == b"queue"
        dump("aliased")
        drop("detach reader", alias)
        dump("after detach")
        mode(0o400)
        dump("read only")
        drop("read only writable detach", attach("read only writable attach", 0))
        drop("read only detach", attach("read only attach", 4096))
        record("read only shmem write", lib.shmget(key, 0, 0o200))
        mode(0o200)
        dump("write only")
        drop("write only detach", attach("write only attach", 0))
        drop("write only read detach", attach("write only read attach", 4096))
        mode(0o600)
        dump("permissions restored")
        checks["bytes after mode changes"] = c.string_at(ptr, 5) == b"queue"
        record("mark shmem removed", lib.shmctl(shm, 0, None))
        dump("removed attached")
        record("key after removal", lib.shmget(key, 0, 0))
        drop("reattach removed detach", attach("reattach removed", 4096))
        drop("detach final", ptr)
        dump("gone")
    finally:
        lib.shmctl(shm, 0, None)
    print(json.dumps(checks, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--platform", default="systrap")
    parser.add_argument("--runsc")
    parser.add_argument("--nonroot", action="store_true")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    opts = dict(nofile=1024, nonroot=args.nonroot, observer=observe_guest)
    left = probe(args.runtime, args.platform, **opts)
    right = probe(args.runsc, None, **opts) if args.runsc else linux_probe(**opts)
    names = sorted(left.keys() | right.keys())
    passed = 0
    for name in names:
        if name in left and name in right and left[name] == right[name]:
            print("match", name, left[name])
            passed += 1
        else:
            print("DIFFERENCE", name, left.get(name), "vs", right.get(name))
    print(f"{passed}/{len(names)} matching observations")
    if args.strict and passed < len(names):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
