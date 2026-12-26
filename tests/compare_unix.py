"""Compare anonymous Unix socket IPC on runb, Linux and runsc."""

import argparse

from compare_ipc import linux_probe, probe


def observe_unix(ipc_only=True):
    import array
    import ctypes as c
    import errno
    import json
    import os
    import select
    import socket
    import struct
    import threading
    import time

    assert ipc_only
    libc = c.CDLL(None, use_errno=True)
    results = {}
    now = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
    stream = socket.SOCK_STREAM
    level = socket.SOL_SOCKET
    creds = socket.SCM_CREDENTIALS

    def observe(name, operation, *args):
        # Each case uses a fresh pair. A failure cannot contaminate a
        # later observation with unread bytes or a changed socket flag.
        try:
            sender, receiver = socket.socketpair(type=kind)
            with sender, receiver:
                value = operation(sender, receiver, *args)
        except OSError as error:
            value = errno.errorcode.get(error.errno, str(error))
        results[f"{label} {name}"] = value

    def identity(data):
        pid, uid, gid = struct.unpack("=iII", data)
        return ["self" if pid == os.getpid() else "zero" if pid == 0 else "other", uid, gid]

    def groups(sender, receiver):
        packed = receiver.getsockopt(level, 59, 1024)  # SO_PEERGROUPS
        return list(array.array('I', packed)) == os.getgroups()

    def credentials(sender, receiver, method):
        receiver.setsockopt(level, socket.SO_PASSCRED, 1)
        if method == "send":
            sender.send(b"x", now)
        else:
            ancillary = []
            if method == "explicit":
                info = struct.pack("=iII", os.getpid(), os.getuid(), os.getgid())
                ancillary = [(level, creds, info)]
            span = memoryview(b"xx")
            if method == "gather":
                vectors = [span[:1], b"", span[1:]]
            elif method == "fragmented":
                vectors = [span[:1], span[:1]]
            else:
                vectors = [b"x"]
            sender.sendmsg(vectors, ancillary, now)
        data, control, _, _ = receiver.recvmsg(16, socket.CMSG_SPACE(12), now)
        expected = b"xx" if method in ("gather", "fragmented") else b"x"
        return [data == expected, [identity(p) for l, t, p in control if (l, t) == (level, creds)]]

    def vectors(sender, receiver, count):
        n = sender.sendmsg([b"x"] * count, [], now)
        return [n, receiver.recv(count, now) == b"x" * n]

    def record(sender, receiver, size):
        body = b"a" * size
        n = sender.sendmsg([body], [], now)
        visible = bool(select.select([receiver], [], [], 0)[0])
        return [n, visible, visible and receiver.recv(size or 1, now) == body[:n]]

    def batch(sender, receiver):
        part = c.create_string_buffer(b"items")
        vec = (c.c_uint64 * 2)(c.addressof(part), 5)
        entry = (0, 0, c.addressof(vec), 1, 0, 0, 0, 0)
        messages = (c.c_uint64 * 24)(*(entry * 3))
        n = libc.sendmmsg(sender.fileno(), messages, 3, now)
        if n < 0:
            return errno.errorcode[c.get_errno()]
        data = [receiver.recv(5, now) for _ in range(n)]
        return [n, list(messages[7::8]), data == [b"items"] * 3]

    def descriptors(sender, receiver):
        fd = os.memfd_create("fixture")
        reader, writer = os.pipe()
        received = []
        try:
            os.write(fd, b"file")
            os.write(writer, b"pipe")
            rights = array.array('i', [fd, reader])
            sender.sendmsg([b"x"], [(level, socket.SCM_RIGHTS, rights)], now)
            data, received, _, _ = socket.recv_fds(receiver, 1, 2, now)
            return [data == b"x", len(received), len(received) == 2 and
                    os.pread(received[0], 4, 0) == b"file" and os.read(received[1], 4) == b"pipe"]
        finally:
            for number in [fd, reader, writer] + received:
                os.close(number)

    def full(sender, receiver, threaded):
        sender.setsockopt(level, socket.SO_SNDBUF, 4096)
        sender.setsockopt(level, socket.SO_SNDTIMEO, struct.pack("ll", 1, 0))
        total = 0
        for _ in range(512):
            try:
                total += sender.send(b"f" * 1024, now)
            except BlockingIOError:
                break
        else:
            return "queue still writable"
        try:
            sender.sendmsg([b"w"], [], now)
            return "accepted nonblocking send"
        except BlockingIOError:
            pass

        def release():
            time.sleep(.05)
            left = total
            while left:
                left -= len(receiver.recv(min(1024, left), now))

        if threaded:
            worker = threading.Thread(target=release)
            worker.start()
            try:
                n = sender.sendmsg([b"w"], [], socket.MSG_NOSIGNAL)
            finally:
                worker.join()
        else:
            child = os.fork()
            if not child:
                try:
                    release()
                except OSError:
                    os._exit(1)
                os._exit(0)
            try:
                n = sender.sendmsg([b"w"], [], socket.MSG_NOSIGNAL)
            finally:
                _, status = os.waitpid(child, 0)
                assert status == 0
        return [n, receiver.recv(1, now) == b"w"]

    kinds = ((stream, "stream"), (socket.SOCK_DGRAM, "datagram"),
             (socket.SOCK_SEQPACKET, "sequenced"))
    for kind, label in kinds:
        observe("peer", lambda a, b: identity(b.getsockopt(level, socket.SO_PEERCRED, 12)))
        observe("peer groups match", groups)
        for method in ("send", "sendmsg", "explicit", "gather", "fragmented"):
            observe("credentials " + method, credentials, method)
        for n in (64, 65, 1024, 1025):
            observe("vectors " + str(n), vectors, n)
        for size in (0, 65537, 131088, 131089, 196608, 212960, 212961, 262144, 262145):
            observe("bytes " + str(size), record, size)
        observe("batch", batch)
        observe("descriptors", descriptors)
        observe("private backpressure", full, False)
    # A shared table can change beneath a stopped sender. Measure
    # that case separately, retaining the original threaded waits.
    ready = threading.Event()
    helper = threading.Thread(target=ready.wait)
    helper.start()
    try:
        for kind, label in kinds:
            observe("credentials shared sendmsg", credentials, "sendmsg")
            observe("backpressure", full, True)
    finally:
        ready.set()
        helper.join()
    print(json.dumps(results, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", help="compare to this runsc binary instead of isolated Linux")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"])
    parser.add_argument("--nonroot", action="store_true", help="use UID 123 and GID 456")
    parser.add_argument("--strict", action="store_true", help="fail if any result differs")
    args = parser.parse_args()
    options = dict(nofile=1024, nonroot=args.nonroot, observer=observe_unix)
    left = probe(args.runtime, args.platform, ipc_only=True, **options)
    right = probe(args.runsc, None, ipc_only=True, **options) if args.runsc else linux_probe(**options)
    if len(left) != 75 or left.keys() != right.keys():
        raise SystemExit("incomplete Unix comparison")
    differences = [key for key in left if left[key] != right[key]]
    for key in differences:
        print("DIFFERENCE", key, left[key], "vs", right[key])
    print(f"{len(left) - len(differences)}/{len(left)} matching observations")
    if args.strict and differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
