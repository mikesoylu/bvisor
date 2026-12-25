"""Exercise amd64 mmsghdr on Linux and virtual netlink sockets.

For the native comparison run Python in the original user namespace.
A rootless user namespace translates kernel UID and GID to overflow IDs.
"""
import ctypes as c
import errno
import socket
import struct
import threading
import time

libc = c.CDLL(None, use_errno=True)
addr = c.addressof
WAITFORONE = 0x10000
sentinel = 0x21212121


def request(seq):
    return struct.pack("=IHHIIBBHiII", 32, 18, 1, seq, 0, 0, 0, 0, 1, 0, 0)


class Batch:
    def __init__(self, count, start=0):
        self.head = c.create_string_buffer(b"!" * (64 * count))
        self.buffers = []
        for i in range(count):
            body = c.create_string_buffer(request(start + i) if start else b"!" * 17)
            vec = c.create_string_buffer(struct.pack("=QQQQ", addr(body), 7, addr(body) + 7, len(body) - 8))
            peer = c.create_string_buffer(struct.pack("=HHII", 16, 0, 0, 0) if start else b"!" * 16)
            ctrl = c.create_string_buffer(b"!" * 64)
            self.buffers.append((body, vec, peer, ctrl))
            struct.pack_into("=QQQQQQI", self.head, i*64, addr(peer), 12 if start else 16,
                             addr(vec), 2, 0 if start else addr(ctrl), 0 if start else 56, 0)

    def length(self, i):
        n, padding = struct.unpack_from("=II", self.head, 64*i+56)
        assert padding == sentinel
        return n

    def check(self, i, seq, truncated=False, cloexec=False):
        body, _, peer, ctrl = self.buffers[i]
        n, kind, _, reply, port = struct.unpack_from("=IHHII", body)
        assert n > 17 and kind == 16 and reply == seq and port == sock.getsockname()[0]
        assert self.length(i) == (n if truncated else 17), (self.length(i), n)
        assert struct.unpack_from("=I", self.head, 64*i+8)[0] == 12
        assert peer.raw[:16] == struct.pack("=HHII", 16, 0, 0, 0) + b"!!!!"
        size, flags = struct.unpack_from("=QI", self.head, 64*i+40)
        assert size == 56 and flags == 32 | (0x40000000 if cloexec else 0), (size, flags)
        assert ctrl.raw[:24] == struct.pack("=QIII", 20, 270, 3, 0) + b"!!!!"
        assert ctrl.raw[24:64] == struct.pack("=QIIIII", 28, 1, 2, 0, 0, 0) + b"!" * 12

    def fault(self, i):
        struct.pack_into("=Q", self.head, i*64+16, 0)


def send_many(count, start, bad=None):
    b = Batch(count, start)
    if bad is not None:
        b.fault(bad)
    n = libc.sendmmsg(sock.fileno(), b.head, count, 0)
    assert n == (count if bad is None else bad), (n, c.get_errno())
    assert all(b.length(i) == (32 if i < n else sentinel) for i in range(count))


def receive(count, flags=0, timeout=None, bad=None):
    b = Batch(count)
    if bad is not None:
        b.fault(bad)
    n = libc.recvmmsg(sock.fileno(), b.head, count, flags, timeout)
    return (-c.get_errno() if n < 0 else n), b


def delayed_send():
    time.sleep(0.05)
    send_many(1, 50)


for kind in (socket.SOCK_DGRAM, socket.SOCK_RAW):
    with socket.socket(socket.AF_NETLINK, kind, 0) as sock:
        sock.bind((0, 0))
        sock.setsockopt(270, 3, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("=qq", 0, 250000))
        assert receive(0)[0] == 0
        assert receive(1, socket.MSG_DONTWAIT)[0] == -errno.EAGAIN
        assert receive(1, socket.MSG_DONTWAIT, (c.c_long * 2)(1, 10**9))[0] == -errno.EINVAL
        assert libc.sendmmsg(sock.fileno(), None, 0, 0) == 0
        assert libc.sendmmsg(sock.fileno(), None, 1, 0) == -1 and c.get_errno() == errno.EFAULT
        assert receive(2, socket.MSG_DONTWAIT, bad=0)[0] == -errno.EFAULT
        assert sock.getsockopt(1, socket.SO_ERROR) == 0
        send_many(3, 10)
        timeout = (c.c_long * 2)(10, 0)
        n, b = receive(4, WAITFORONE | socket.MSG_TRUNC | 0x40000000, timeout)
        assert n == 3 and 0 < timeout[0] < 10 and b.length(3) == sentinel, (n, list(timeout))
        for i in range(n):
            b.check(i, 10 + i, True, True)

        send_many(3, 20, bad=2)
        n, b = receive(2, socket.MSG_PEEK)
        assert n == 2
        b.check(0, 20)
        b.check(1, 20)
        n, b = receive(2, timeout=(c.c_long * 2)())
        assert n == 1 and b.length(1) == sentinel
        b.check(0, 20)
        n, b = receive(1)
        assert n == 1
        b.check(0, 21)

        send_many(2, 30)
        n, b = receive(2, bad=1)
        assert n == 1 and b.length(1) == sentinel
        b.check(0, 30)
        assert sock.getsockopt(1, socket.SO_ERROR) == errno.EFAULT
        assert sock.getsockopt(1, socket.SO_ERROR) == 0
        n, b = receive(1)
        assert n == 1
        b.check(0, 31)

        for queued in (0, 1):
            if queued:
                send_many(1, 40)
            thread = threading.Thread(target=delayed_send)
            thread.start()
            n, b = receive(2, 0 if queued else WAITFORONE)
            thread.join()
            assert n == 1 + queued
            if queued:
                b.check(0, 40)
            b.check(queued, 50)

        send_many(1, 60)
        before = time.monotonic()
        n, b = receive(2)
        assert n == 1 and time.monotonic() - before > 0.1
        b.check(0, 60)

        # Exercise ordinary mmsg calls while a netlink endpoint is live.
        sender, reader = socket.socketpair(type=socket.SOCK_DGRAM)
        with sender, reader:
            b = Batch(2, 70)
            for i in range(2):
                struct.pack_into("=QQ", b.head, 64*i, 0, 0)
            assert libc.sendmmsg(sender.fileno(), b.head, 2, 0) == 2
            b = Batch(2)
            assert libc.recvmmsg(reader.fileno(), b.head, 2, socket.MSG_DONTWAIT, None) == 2
            for i in range(2):
                assert b.length(i) == 17 and b.buffers[i][0].raw[:17] == request(70+i)[:17]
