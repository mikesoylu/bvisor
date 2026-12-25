"""Exercise UDP SEND_ZC and SENDMSG_ZC with explicit release notifications."""
import ctypes as c
import errno
import socket
import struct
import sys
import time

if "Ring" not in globals():
    from uring import CQE32, CQSIZE, SQE128, Ring, addr, syscall


COPIED = -(1 << 31)
MORE, NOTIF = 2, 8


def completions(q, count):
    result = []
    deadline = time.monotonic() + 3
    while len(result) < count:
        if q.read(q.cq[0]) == q.read(q.cq[1]):
            assert time.monotonic() < deadline, result
            q.submit(0)
            time.sleep(.001)
        else:
            result.append(q.pop())
    assert q.read(q.cq[0]) == q.read(q.cq[1])
    return result


def sends(family, host, mode):
    q = Ring(8, CQE32 | SQE128)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    other = socket.socket(family, socket.SOCK_DGRAM)
    try:
        payload = c.create_string_buffer(b"hello, world")
        vec = (c.c_ulong * 4)(addr(payload), 5, addr(payload) + 7, 5)
        msg = c.create_string_buffer(struct.pack("=QQQQQQQ", 0, 0, addr(vec), 2, 0, 0, 0))
        sock.bind((host, 0))
        sock.connect(sock.getsockname())
        sock.settimeout(2)
        other.bind((host, 0))
        other.settimeout(2)
        name = struct.pack("H", family) + struct.pack("!H", other.getsockname()[1])
        name += (socket.inet_aton(host) + bytes(8) if family == 2 else
                 bytes(4) + socket.inet_pton(10, host) + bytes(4))
        dest = c.create_string_buffer(name)

        def push(op, priority=8, **kwargs):
            fields = dict(buf=addr(payload if op == 47 else msg), length=12 if op == 47 else 1,
                          fd=sock.fileno(), op_flags=socket.MSG_DONTWAIT, ioprio=priority)
            fields.update(kwargs)
            q.push(op, 71, **fields)

        def send(op, result, packet=None, priority=8, single=False, **kwargs):
            push(op, priority, **kwargs)
            assert q.submit(1, 1) == 1
            if packet is not None:
                receiver = other if kwargs.get("fd") == other.fileno() else sock
                assert receiver.recv(64) == packet
            if single:
                assert q.pop() == (71, result, 0)
                return
            pair = completions(q, 2)
            usage = COPIED if priority & 8 else 0
            assert pair == [(71, result, MORE), (71, usage, NOTIF)], (op, pair, result, usage)

        for op in (47, 48):
            if mode == "host":
                send(op, -errno.EOPNOTSUPP)
                continue
            packet = b"hello, world" if op == 47 else b"helloworld"
            send(op, len(packet), packet, priority=0)
            send(op, len(packet), packet)
            send(op, len(packet), packet, priority=9, op_flags=0)
            send(op, -errno.EAGAIN, priority=9)
            send(op, -errno.EBADF, fd=-1)
            send(op, -errno.EDESTADDRREQ, fd=other.fileno())
            send(op, -errno.EINVAL, single=True, flags=64)
            send(op, -errno.EINVAL, single=True, addr3=1)
            send(op, -errno.EINVAL, priority=2)
            if op == 47:
                send(op, 0, b"", length=0)
                send(op, 12, packet, offset=addr(dest), file_index=len(name), fd=other.fileno())
            else:
                struct.pack_into("=QI", msg, 0, addr(dest), len(name))
                send(op, 10, packet, fd=other.fileno())
                struct.pack_into("=QI", msg, 0, 0, 0)
                send(op, -errno.EFAULT, buf=1)
            for error in (False, True):
                push(op, flags=4, fd=other.fileno() if error else sock.fileno())
                q.push(0, 72)
                assert q.submit(2, 1) == 2
                if not error:
                    assert sock.recv(64) == packet
                entries = completions(q, 3)
                assert entries[0] == (71, -errno.EDESTADDRREQ if error else len(packet), MORE)
                assert sorted(entries[1:]) == [(71, COPIED, NOTIF), (72, -errno.ECANCELED if error else 0, 0)]

        if mode == "host":
            return
        # Fixed payloads must stay within the registered range.
        fixed = (c.c_ulong * 2)(addr(payload), 12)
        syscall(427, q.fd, 0, addr(fixed), 1)
        send(47, 5, b"world", priority=12, buf=addr(payload) + 7, length=5)
        send(47, -errno.EFAULT, priority=12, buf_index=2)
        send(47, -errno.EFAULT, priority=12, buf=addr(payload) + 7, length=6)
        send(48, -errno.EINVAL, priority=12)
        syscall(427, q.fd, 1, 0, 0)
        q.close()
        q = Ring(4, CQSIZE, 4)
        # A completion pair can straddle the end of the mapping.
        for i in range(3):
            q.push(0, i)
        assert q.submit(3, 3) == 3
        assert completions(q, 3) == [(i, 0, 0) for i in range(3)]
        send(47, 12, b"hello, world")
        if mode == "guest":
            for i in range(3):
                q.push(0, i)
            push(47)
            assert q.submit(4, 4) == 4
            assert completions(q, 4) == [(i, 0, 0) for i in range(3)] + [(71, -errno.EOVERFLOW, 0)]
            sock.setblocking(False)
            try:
                sock.recv(64)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("packet sent without room for its notification")
    finally:
        sock.close()
        other.close()
        q.close()


for family, host in ((2, "127.0.0.1"), (10, "::1")):
    sends(family, host, sys.argv[1] if len(sys.argv) > 1 else "linux")
print("copied sends")
