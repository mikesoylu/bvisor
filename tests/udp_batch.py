"""Batched UDP on connected IPv4 and IPv6 loopback endpoints."""

import ctypes
import errno
import mmap
import socket
import struct

lib = ctypes.CDLL(None, use_errno=True)


class Batch:
    """Keep each amd64 mmsghdr, iovec and payload alive through the call."""

    def __init__(self, count, length):
        self.count = count
        self.length = length
        self.data = ctypes.create_string_buffer(count * length)
        self.messages = ctypes.create_string_buffer(count * 64)
        self.vectors = ctypes.create_string_buffer(count * 16)
        for i in range(count):
            struct.pack_into("=QQ", self.vectors, i * 16,
                             ctypes.addressof(self.data) + i * length, length)
            struct.pack_into("=8Q", self.messages, i * 64,
                             0, 0, ctypes.addressof(self.vectors) + i * 16, 1, 0, 0, 0, 0)

    def check(self, n, flags=0, length=None):
        for i in range(n):
            assert struct.unpack_from("=I", self.messages, i * 64 + 56)[0] == (length or self.length)
            assert struct.unpack_from("=I", self.messages, i * 64 + 48)[0] == flags

    def send(self, tx, n):
        result = lib.sendmmsg(tx.fileno(), self.messages, self.count, socket.MSG_NOSIGNAL)
        assert result == n, (result, ctypes.get_errno(), n)
        self.check(n)

    def receive(self, rx, n, flags=0):
        result = lib.recvmmsg(rx.fileno(), self.messages, self.count, flags | socket.MSG_DONTWAIT, None)
        assert result == n, (result, ctypes.get_errno(), n)


def exercise(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as tx, socket.socket(family, socket.SOCK_DGRAM) as rx:
        rx.bind((address, 0))
        tx.connect(rx.getsockname())
        count = 16
        size = 1200
        sent = Batch(count, size)
        sent.data.raw = b"".join(bytes([i + 1]) * size for i in range(count))
        with tx.dup() as alias:
            sent.send(alias, count)
        exact = Batch(count, size)
        with rx.dup() as alias:
            exact.receive(alias, count)
        exact.check(count)
        assert exact.data.raw == sent.data.raw

        # Each record has an independent MSG_TRUNC, even across pages.
        for flags in (0, socket.MSG_TRUNC):
            sent.send(tx, count)
            short = Batch(count, 7)
            short.receive(rx, count, flags)
            short.check(count, socket.MSG_TRUNC, size if flags else 7)
            assert short.data.raw == b"".join(bytes([i + 1]) * 7 for i in range(count))

        # The first three complete records still count on an incomplete
        # iovec table. A short nonblocking receive reports the queued prefix.
        struct.pack_into("=Q", sent.messages, 3 * 64 + 16, 0)
        sent.send(tx, 3)
        partial = Batch(count, size)
        partial.receive(rx, 3)
        partial.check(3)
        assert partial.data.raw[:3 * size] == sent.data.raw[:3 * size]
        partial.receive(rx, -1)
        assert ctypes.get_errno() == errno.EAGAIN

        # A read-only buffer in the middle of the receive list must
        # consume just the successful prefix and the failed datagram.
        # Later messages stay queued, with no replay of earlier outputs.
        protected = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        try:
            address = ctypes.addressof(ctypes.c_char.from_buffer(protected))
            assert lib.mprotect(ctypes.c_void_p(address), 4096, mmap.PROT_READ) == 0
            subset = Batch(5, 64)
            subset.data.raw = b"".join(bytes([i + 1]) * 64 for i in range(5))
            subset.send(tx, 5)
            failed = Batch(5, 64)
            struct.pack_into("=Q", failed.vectors, 2 * 16, address)
            failed.receive(rx, 2)
            failed.check(2)
            assert failed.data.raw[:128] == subset.data.raw[:128]
            assert failed.data.raw[128:] == bytes(192)
            assert rx.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
            assert rx.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            tail = Batch(2, 64)
            tail.receive(rx, 2)
            tail.check(2)
            assert tail.data.raw == subset.data.raw[192:]

            # With no prefix EFAULT is reported synchronously.
            subset.send(tx, 5)
            struct.pack_into("=Q", failed.vectors, 0, address)
            failed.receive(rx, -1)
            assert ctypes.get_errno() == errno.EFAULT
            assert rx.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            tail = Batch(4, 64)
            tail.receive(rx, 4)
            tail.check(4)
            assert tail.data.raw == subset.data.raw[64:]
        finally:
            protected.close()

        # Length and status writes leave both alignment gaps untouched.
        # Empty datagrams still occupy one completion slot.
        assert tx.send(b'') == 0
        assert tx.send(b'xy') == 2
        status = Batch(2, 4)
        for index in range(2):
            struct.pack_into("=I", status.messages, index * 64 + 52, 0x01234567)
            struct.pack_into("=I", status.messages, index * 64 + 60, 0x89abcdef)
        status.receive(rx, 2)
        for index, n in enumerate((0, 2)):
            assert struct.unpack_from("=4I", status.messages, index * 64 + 48) == (0, 0x01234567, n, 0x89abcdef)
        assert status.data.raw == b'\0\0\0\0xy\0\0'

        # Requesting destination metadata without a control buffer sets
        # MSG_CTRUNC separately for each datagram in the batch.
        level, option = (0, 8) if family == socket.AF_INET else (41, 49)
        rx.setsockopt(level, option, 1)
        marked = Batch(3, 4)
        marked.send(tx, 3)
        marked.receive(rx, 3)
        marked.check(3, socket.MSG_CTRUNC)
        rx.setsockopt(level, option, 0)

        # Earlier length output can also be a later payload. Native
        # per-entry ordering makes the second packet contain the first length.
        shared = Batch(2, 4)
        shared.data.raw = b"data----"
        struct.pack_into("=Q", shared.vectors, 16, ctypes.addressof(shared.messages) + 56)
        shared.send(tx, 2)
        result = Batch(2, 4)
        result.receive(rx, 2)
        result.check(2)
        assert result.data.raw == b"data" + struct.pack("=I", 4)


for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    exercise(family, address)
print("UDP batch checks passed")
