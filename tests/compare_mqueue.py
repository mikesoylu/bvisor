"""Compare POSIX queue operations and errno against a private Linux IPC namespace."""

import argparse

from compare_ipc import linux_probe, probe


def observe_queues(ipc_only=True):
    import ctypes as c
    import errno
    import fcntl
    import json
    import os
    import resource
    import select
    import struct

    assert ipc_only
    lib = c.CDLL(None, use_errno=True)
    call = lib.syscall
    # Remove the capabilities granted by Linux in a fresh user namespace.
    assert call(126, (c.c_uint32 * 2)(0x20080522, 0), (c.c_uint32 * 6)()) == 0
    os.umask(0o027)
    attrs = struct.pack("=8q", 0, 3, 16, 0, 0, 0, 0, 0)
    expire = bytes(16)
    create = os.O_CREAT | os.O_EXCL | os.O_NONBLOCK
    name = b"mq-test"
    results = {}

    def record(key, rc):
        assert key not in results
        results[key] = rc if rc >= 0 else errno.errorcode[c.get_errno()]
        return rc

    def opened(label, path, flags, attr=attrs, *, cleanup=True):
        fd = call(240, path, flags, 0o666, attr)
        record(label, 0 if fd >= 0 else fd)
        if cleanup:
            record(label + " cleanup", call(241, path))
        if fd >= 0:
            os.close(fd)

    def state(label, fd):
        buf = c.create_string_buffer(64)
        record(label + " getattr", call(245, fd, None, buf))
        results[label + " fields"] = struct.unpack("=8q", buf.raw)
        results[label + " status flags"] = fcntl.fcntl(fd, fcntl.F_GETFL)
        p = select.poll()
        p.register(fd, select.POLLIN | select.POLLOUT)
        results[label + " readiness"] = [flags for _, flags in p.poll(0)]

    for i, path in enumerate((b"", b".", b"..", b"a/b", b"a" * 255, b"a" * 256, b"raw-\xff")):
        opened(f"open name {i}", path, create | os.O_RDONLY)
    for flags in (0, os.O_WRONLY, os.O_RDWR, 3, os.O_TRUNC, os.O_APPEND, os.O_CLOEXEC, os.O_DIRECT):
        opened(f"create flags {flags}", name, create | flags)
    for count, size in ((0, 8), (-1, 8), (1, 0), (1, -1), (1, 1), (1, 16)):
        attr = struct.pack("=8q", -1, count, size, -1, 0, 0, 0, 0)
        opened(f"create attrs {count} {size}", name, create, attr)
    for flags in (3, os.O_DIRECTORY, os.O_NOFOLLOW):
        mode = "access " + str(flags)
        meta = call(240, name, create | flags, 0o666, attrs)
        record(mode, 0 if meta >= 0 else meta)
        if meta < 0:
            call(241, name)
            continue
        try:
            state(mode, meta)
            data = c.create_string_buffer(16)
            record(mode + " send", call(242, meta, b"a", 1, 0, expire))
            record(mode + " receive", call(243, meta, data, 16, None, expire))
            record(mode + " chmod", call(91, meta, 0o600))
            record(mode + " seek", call(8, meta, 0, 0))
        finally:
            os.close(meta)
            assert call(241, name) == 0
    for extra in (0, os.O_CLOEXEC):
        key = f"cloexec {extra}"
        first = call(240, name, create | extra, 0o600, attrs)
        assert first >= 0 and call(241, name) == 0
        second = call(32, first)
        assert second >= 0
        try:
            results[key + " open"] = fcntl.fcntl(first, fcntl.F_GETFD)
            results[key + " dup"] = fcntl.fcntl(second, fcntl.F_GETFD)
            fcntl.fcntl(first, fcntl.F_SETFD, 0)
            fcntl.fcntl(second, fcntl.F_SETFD, 1)
            results[key + " clear"] = fcntl.fcntl(first, fcntl.F_GETFD)
            results[key + " set"] = fcntl.fcntl(second, fcntl.F_GETFD)
            results[key + " status"] = fcntl.fcntl(first, fcntl.F_GETFL)
            results[key + " alias status"] = fcntl.fcntl(second, fcntl.F_GETFL)
        finally:
            os.close(first)
            os.close(second)
    fd = call(240, name, create | os.O_RDWR, 0o666, attrs)
    assert fd >= 0
    duplicate = os.dup(fd)
    reader = call(240, name, os.O_NONBLOCK | os.O_RDONLY, 0, None)
    writer = call(240, name, os.O_NONBLOCK | os.O_WRONLY, 0, None)
    assert reader >= 0 and writer >= 0
    try:
        results["umask"] = os.fstat(fd).st_mode & 0o777
        results["cloexec"] = fcntl.fcntl(fd, fcntl.F_GETFD)
        for flags in (os.O_CREAT, os.O_EXCL, os.O_TRUNC, os.O_RDWR, create, 3):
            opened(f"reopen flags {flags}", name, flags, cleanup=False)
        state("initial", fd)
        buf = c.create_string_buffer(64)
        for flags in (os.O_APPEND, -1, 0, os.O_NONBLOCK):
            attr = struct.pack("=8q", flags, -1, -1, -1, -1, -1, -1, -1)
            record(f"setattr {flags}", call(245, duplicate, attr, buf))
            results[f"old flags {flags}"] = struct.unpack_from("=q", buf.raw)[0]
            state(f"flags {flags}", fd)
        for flags in (0x100000, 0x8000, os.O_TRUNC | os.O_APPEND, 3, os.O_TRUNC, os.O_APPEND,
                      os.O_DIRECT, os.O_SYNC, os.O_DSYNC, os.O_NOFOLLOW, os.O_DIRECTORY):
            testfd = call(240, name, flags | os.O_NONBLOCK, 0, None)
            tag = f"special flags {flags}"
            record(tag, 0 if testfd >= 0 else testfd)
            if testfd < 0:
                continue
            results[tag + " status"] = fcntl.fcntl(testfd, fcntl.F_GETFL)
            record(tag + " setattr", call(245, testfd, None, buf))
            record(tag + " receive empty", call(243, testfd, buf, 16, None, expire))
            record(tag + " send", call(242, testfd, b"x", 1, 0, expire))
            if results[tag + " send"] == 0:
                assert call(243, fd, buf, 16, None, expire) == 1
            os.close(testfd)
        # Error precedence and a timed wait on a blocking description.
        blocking = call(240, name, os.O_RDWR, 0, None)
        assert blocking >= 0
        record("expired receive", call(243, blocking, buf, 16, None, expire))
        for tag, target in (("missing", -1), ("reader", reader), ("writer", writer), ("rw", blocking)):
            bad = struct.pack("=2q", 0, 1000000000)
            record(tag + " invalid priority", call(242, target, b"x", 1, 32768, expire))
            record(tag + " invalid priority and time", call(242, target, b"x", 1, 32768, bad))
            record(tag + " invalid time", call(243, target, buf, 16, None, bad))
            record(tag + " short buffer", call(243, target, buf, 0, None, expire))
            record(tag + " set invalid flags", call(245, target, bytes([1]) + bytes(63), None))
            record(tag + " no attributes", call(245, target, None, None))
        os.close(blocking)
        record("send readonly", call(242, reader, b"x", 1, 0, expire))
        record("receive writeonly", call(243, writer, buf, 16, None, expire))
        record("short receive", call(243, reader, buf, 15, None, expire))
        record("long send", call(242, writer, bytes(17), 17, 0, expire))
        for i, stamp in enumerate(((-1, 0), (0, -1), (0, 1000000000), (0, 0))):
            deadline = struct.pack("=2q", *stamp)
            record(f"empty receive deadline {i}", call(243, reader, buf, 16, None, deadline))
        for priority in (-1, 32768, 32767, 0):
            record(f"priority {priority}", call(242, fd, None, 0, priority, expire))
            record(f"drain {priority}", call(243, fd, buf, 16, None, expire))
        for i, (value, priority) in enumerate(((b"a", 3), (b"b", 7), (b"c", 7), (b"d", 5))):
            record(f"send {i}", call(242, writer, value, 1, priority, expire))
        state("full", fd)
        record("unlink", call(241, name))
        record("unlink twice", call(241, name))
        opened("same name", name, create)
        for i in range(4):
            priority = c.c_uint()
            count = record(f"receive {i}", call(243, duplicate, buf, 16, c.byref(priority), expire))
            if count >= 0:
                results[f"message {i}"] = [buf.raw[:count].hex(), priority.value]
        state("drained", fd)
        before, hard = resource.getrlimit(resource.RLIMIT_MSGQUEUE)
        resource.setrlimit(resource.RLIMIT_MSGQUEUE, (0, hard))
        try:
            opened("zero rlimit", name, create)
        finally:
            resource.setrlimit(resource.RLIMIT_MSGQUEUE, (before, hard))
        opened("restored rlimit", name, create)
    finally:
        for slot in (reader, writer, duplicate, fd):
            os.close(slot)
        call(241, name)
    print(json.dumps(results, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"])
    parser.add_argument("--nonroot", action="store_true", help="use UID 123 and GID 456")
    parser.add_argument("--strict", action="store_true", help="fail if any result differs")
    args = parser.parse_args()
    options = dict(nofile=1024, nonroot=args.nonroot, observer=observe_queues)
    left = probe(args.runtime, args.platform, ipc_only=True, **options)
    right = linux_probe(**options)
    if len(right) != 232:
        raise SystemExit("incomplete Linux POSIX queue reference")
    differences = [key for key in sorted(left.keys() | right.keys()) if left.get(key) != right.get(key)]
    for key in differences:
        print("DIFFERENCE", key, left.get(key), "vs", right.get(key))
    names = left.keys() | right.keys()
    print(f"{len(names) - len(differences)}/{len(names)} matching observations")
    if args.strict and differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
