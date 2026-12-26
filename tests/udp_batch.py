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


def destination(family, endpoint):
    host, port = endpoint.getsockname()[:2]
    raw = struct.pack("=H", family) + struct.pack("!H", port)
    ip = socket.inet_pton(family, host)
    return raw + (ip + bytes(8) if family == socket.AF_INET else bytes(4) + ip + bytes(4))


def explicit_destination(family, address, other):
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as target:
        target.bind((address, 0))
        sender.bind((address, 0))
        name = ctypes.create_string_buffer(destination(family, target))
        packets = Batch(8, 4)
        packets.data.raw = bytes(range(32))
        for i in range(8):
            struct.pack_into("=QI", packets.messages, i * 64, ctypes.addressof(name), len(name.raw) - 1)
        with sender.dup() as alias:
            for connected in (False, True):
                if connected:
                    sender.connect(other.getsockname())
                packets.send(alias, 8)
                result = Batch(8, 4)
                result.receive(target, 8)
                assert result.data.raw == packets.data.raw
                result.receive(other, -1)
                assert ctypes.get_errno() == errno.EAGAIN

        # A different target in the middle must send only that record
        # to its own receiver and preserve the order of all the others.
        different = ctypes.create_string_buffer(destination(family, other))
        struct.pack_into("=Q", packets.messages, 3 * 64, ctypes.addressof(different))
        packets.send(sender, 8)
        result = Batch(7, 4)
        result.receive(target, 7)
        assert result.data.raw == packets.data.raw[:12] + packets.data.raw[16:]
        assert other.recv(4, socket.MSG_DONTWAIT) == packets.data.raw[12:16]


def receive_controls(family, address):
    v4 = family == socket.AF_INET
    level, key, ttl, reply = (0, 8, 12, 2) if v4 else (41, 49, 51, 52)
    info = 8 if v4 else 50
    with socket.socket(family, socket.SOCK_DGRAM) as tx, socket.socket(family, socket.SOCK_DGRAM) as rx:
        rx.bind((address, 0))
        tx.connect(rx.getsockname())
        rx.setsockopt(level, key, 1)
        rx.setsockopt(level, ttl, 1)
        rx.setsockopt(1, 35, 1)  # SO_TIMESTAMPNS
        raw = socket.inet_pton(family, address)
        interface = struct.pack("=I", socket.if_nametoindex("lo"))
        expected = interface + raw + raw if v4 else raw + interface
        assert tx.send(b"abcdef") == 6
        # Reversed and overlapping outputs still follow iovec order.
        data = bytearray(b"--------")
        n, controls, flags, peer = rx.recvmsg_into([memoryview(data)[3:6], memoryview(data)[1:4]], 128)
        assert n == 6 and flags == 0 and data == b"-defbc--", (n, flags, data)
        assert peer == tx.getsockname()
        assert [(c[0], c[1]) for c in controls] == [(1, 35), (level, info), (level, reply)]
        assert controls[1][2] == expected
        assert len(controls[2][2]) == 4 and 1 <= struct.unpack("=I", controls[2][2])[0] <= 255
        seconds, nanos = struct.unpack("=QQ", controls[0][2])
        assert seconds > 0 and nanos < 10**9

        # A read-only address faults after the payload was written.
        protected = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        try:
            pointer = ctypes.addressof(ctypes.c_char.from_buffer(protected))
            assert lib.mprotect(ctypes.c_void_p(pointer), 4096, mmap.PROT_READ) == 0
            records = Batch(1, 4)
            struct.pack_into("=QI", records.messages, 0, pointer, 64)
            assert tx.send(b"abcd") == 4
            n = lib.recvmsg(rx.fileno(), records.messages, socket.MSG_DONTWAIT)
            assert n == -1 and ctypes.get_errno() == errno.EFAULT, (n, ctypes.get_errno())
            assert records.data.raw == b"abcd"
            assert lib.recvmsg(rx.fileno(), records.messages, socket.MSG_DONTWAIT) == -1
            assert ctypes.get_errno() == errno.EAGAIN
        finally:
            protected.close()

        # Independent capacities exercise the header-only, truncated
        # and fully aligned forms of the same three control records.
        capacities = (0, 1, 16, 32, 50, 64, 96, 160)
        stride = 160
        batch = Batch(len(capacities), 4)
        records = ctypes.create_string_buffer(b"_" * (len(capacities) * stride))
        for i, capacity in enumerate(capacities):
            struct.pack_into("=QQ", batch.messages, i * 64 + 32,
                             ctypes.addressof(records) + i * stride, capacity)
            assert tx.send(b"abcd!") == 5
        batch.receive(rx, len(capacities))
        assert batch.data.raw == b"abcd" * len(capacities)
        for i, capacity in enumerate(capacities):
            data = records.raw[i * stride:(i + 1) * stride]
            stamp = data[16:32]
            if capacity >= 32:
                seconds, nanos = struct.unpack("=QQ", stamp)
                assert seconds > 0 and nanos < 10**9
            wanted = bytearray(b"_" * stride)
            records_used = 0
            expected_flags = socket.MSG_TRUNC
            for family_id, code, body in ((1, 35, stamp), (level, info, expected), (level, reply, controls[2][2])):
                remaining = capacity - records_used
                if remaining < 16:
                    expected_flags |= socket.MSG_CTRUNC
                    break
                actual = min(remaining, 16 + len(body))
                struct.pack_into("=QII", wanted, records_used, actual, family_id, code)
                wanted[records_used + 16:records_used + actual] = body[:actual - 16]
                records_used += min(remaining, socket.CMSG_SPACE(len(body)))
                if actual < 16 + len(body):
                    expected_flags |= socket.MSG_CTRUNC
                    break
            status = struct.unpack_from("=QI4xI", batch.messages, i * 64 + 40)
            assert status == (records_used, expected_flags, 4), (i, status, records_used, expected_flags)
            assert data == wanted, (i, data, wanted)

        # Each GRO aggregate has a separate cmsg without modifying padding.
        rx.setsockopt(level, key, 0)
        rx.setsockopt(level, ttl, 0)
        rx.setsockopt(1, 35, 0)
        rx.setsockopt(17, 104, 1)
        tx.setsockopt(17, 103, 3)
        grouped = Batch(3, 7)
        metadata = ctypes.create_string_buffer(b"_" * 96)
        for i in range(3):
            struct.pack_into("=QQ", grouped.messages, i * 64 + 32, ctypes.addressof(metadata) + i * 32, 32)
            assert tx.send(bytes([i + 1]) * 7) == 7
        grouped.receive(rx, 3)
        grouped.check(3)
        assert grouped.data.raw == bytes([1]) * 7 + bytes([2]) * 7 + bytes([3]) * 7
        for i in range(3):
            assert struct.unpack_from("=Q", grouped.messages, i * 64 + 40) == (24,)
            assert struct.unpack_from("=QIII", metadata, i * 32) == (20, 17, 104, 3)
            assert metadata.raw[i * 32 + 20:(i + 1) * 32] == b"_" * 12


def exercise(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as tx, socket.socket(family, socket.SOCK_DGRAM) as rx:
        rx.bind((address, 0))
        explicit_destination(family, address, rx)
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

        # A short source buffer receives a prefix but msg_namelen
        # always reports the full sockaddr length for this family.
        capacities = (0, 1, 5, 16, 27, 64)
        records = Batch(len(capacities), 4)
        sources = ctypes.create_string_buffer(b"_" * (64 * len(capacities)))
        expected = []
        with socket.socket(family, socket.SOCK_DGRAM) as second:
            second.connect(rx.getsockname())
            for i, capacity in enumerate(capacities):
                sender = tx if i % 2 == 0 else second
                assert sender.send(b"data") == 4
                expected.append(destination(family, sender))
                struct.pack_into("=QII", records.messages, i * 64, ctypes.addressof(sources) + i * 64,
                                 capacity, 0xffaaffaa)
        records.receive(rx, len(capacities))
        records.check(len(capacities))
        assert records.data.raw == b"data" * len(capacities)
        for i, capacity in enumerate(capacities):
            assert struct.unpack_from("=II", records.messages, i * 64 + 8) == (len(expected[i]), 0xffaaffaa)
            assert sources.raw[i * 64:(i + 1) * 64] == expected[i][:capacity].ljust(64, b"_")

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

        # MSG_WAITFORONE and O_NONBLOCK on an alias both return only
        # the queued prefix. The unfilled headers must remain untouched.
        for mode in ("wait", "nonblocking"):
            with rx.dup() as alias:
                alias.setblocking(mode != "nonblocking")
                try:
                    batch = Batch(8, 4)
                    for word in (b"AAAA", b"BBBB", b"CCCC"):
                        assert tx.send(word) == 4
                    tail = batch.messages.raw[3 * 64:]
                    flags = 0x10000 if mode == "wait" else 0
                    n = lib.recvmmsg(rx.fileno(), batch.messages, 8, flags, None)
                    assert n == 3 and batch.messages.raw[3 * 64:] == tail
                    assert batch.data.raw == b"AAAABBBBCCCC" + bytes(20)
                    batch.check(3)
                    assert alias.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
                finally:
                    alias.setblocking(True)

        # The next header still has to be readable. An invalid vector
        # table after the queued prefix leaves a pending fault.
        batch = Batch(4, 4)
        struct.pack_into("=Q", batch.messages, 2 * 64 + 16, 0)
        assert tx.send(b"abcd") == 4 and tx.send(b"efgh") == 4
        batch.receive(rx, 2)
        assert batch.data.raw[:8] == b"abcdefgh"
        assert rx.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == errno.EFAULT
        assert rx.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0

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
    receive_controls(family, address)
print("UDP batch checks passed")
