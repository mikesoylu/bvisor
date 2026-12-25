"""Compare nonblocking UDP multishot receives with Linux."""
import ctypes as c
import errno
import mmap
import os
import socket
import struct
import sys

if "Ring" not in globals():
    from uring import CQE32, NO_SQARRAY, SQE128, Ring, addr, syscall


def multishot(family, host, guest, external):
    q = Ring(8, CQE32 | NO_SQARRAY | SQE128)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    group = 593
    target = c.create_string_buffer(4096)
    base = addr(target)
    app = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)

    def send(*messages):
        for data in messages:
            assert sock.sendto(data, sock.getsockname()) == len(data)

    def provide(count, first=10, length=6):
        q.push(31, 7, count, buf=base, offset=first, length=length, buf_index=group)
        assert q.submit(1, 1) == 1 and q.pop() == (7, 0, 0)

    def shot(n, bid, flags=0):
        return n, (bid << 16) | 3 | flags

    def receive(*expected, flags=32, priority=2, mode=64, **kwargs):
        q.push(27, 79, sock.fileno(), flags=flags, ioprio=priority, op_flags=mode, buf_index=group, **kwargs)
        assert q.submit(1, 1) == 1
        for n, cflags in expected:
            got = q.pop()
            assert got == (79, n, cflags), (got, expected)
        assert q.read(q.cq[1]) == q.read(q.cq[0])

    try:
        provide(4)
        if external:
            receive((-errno.EOPNOTSUPP, 0))
            return
        invalid = (-errno.EINVAL, 0)
        again = (-errno.EAGAIN, 0)
        empty = (-errno.ENOBUFS, 0)
        receive(invalid, length=1)
        receive(invalid, mode=64 | socket.MSG_WAITALL)
        receive(invalid, file_index=1)
        receive(invalid, offset=1)
        receive(invalid, priority=6)
        if guest:
            receive((-errno.EOPNOTSUPP, 0), mode=0)
        receive(again)
        send(b"abc", b"abcdefghi")
        receive(again, priority=3)
        receive(shot(3, 10), shot(9, 11), again, mode=64 | socket.MSG_TRUNC)
        assert target.raw[:12] == b"abc\0\0\0abcdef"
        send(b"x", b"", b"y")
        receive(shot(1, 12), (0, 0))
        receive(shot(1, 13), empty)
        assert target.raw[12:19] == b"x" + bytes(5) + b"y"
        send(b"peek")
        receive(empty)
        provide(3, 60000)
        receive(shot(4, 60000), shot(4, 60001), shot(4, 60002), empty, mode=64 | socket.MSG_PEEK)
        assert sock.recv(8) == b"peek"
        # Incremental slots report BUF_MORE while a tail is still usable.
        struct.pack_into("=QIHHQIH", app, 0, base, 10, 33, 2, base + 10, 8, 39)
        reg = c.create_string_buffer(struct.pack("=QIHH24x", addr(c.c_char.from_buffer(app)), 4, group, 2))
        syscall(427, q.fd, 22, addr(reg), 1)
        send(b"abcdef", b"ghijkl", b"mn")
        receive(shot(6, 33, 16), shot(4, 33), shot(2, 39, 16), again)
        assert target.raw[:12] == b"abcdefghijmn"
        send(b"opqrst")
        receive(shot(6, 39), empty)
        assert target.raw[10:18] == b"mnopqrst"
        reg = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
        syscall(427, q.fd, 23, addr(reg), 1)
        if guest:
            # The final available CQE must terminate the operation.
            # Leave subsequent packets for the next receive.
            provide(20)
            send(*(bytes([i]) for i in range(19)))
            receive(*(shot(1, 10 + i) for i in range(15)), (1, (25 << 16) | 1))
            receive(shot(1, 26), shot(1, 27), shot(1, 28), again)
            assert target.raw[:19 * 6:6] == bytes(range(19))
    finally:
        q.close()
        app.close()
        sock.close()


def messages(family, host, external):
    q = Ring(8)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    level, option, kind = (0, 12, 2) if family == 2 else (41, 51, 52)
    sock.setsockopt(level, option, 1)
    sock.setsockopt(level, 2 if family == 2 else 16, 53)
    source = struct.pack("=H", family) + struct.pack("!H", sock.getsockname()[1])
    source += socket.inet_aton(host) + bytes(8) if family == 2 else bytes(4) + socket.inet_pton(10, host) + bytes(4)
    control = struct.pack("=QIII", 20, level, kind, 53)
    target = c.create_string_buffer(b"@" * 512)
    group = 128

    def provide(count, size):
        q.push(31, 1, count, buf=addr(target), length=size, offset=111, buf_index=group)
        assert q.submit(1, 1) == 1 and q.pop() == (1, 0, 0)

    def receive(name, ancillary, *expected, flags=64, first=0):
        # Iovec length can limit the first selection. No nested pointer
        # in this template is a destination for the multishot output.
        vec = c.create_string_buffer(struct.pack("=QQ", 1, first))
        header = c.create_string_buffer(struct.pack("=QI4xQQQQI4x", 0, name, addr(vec),
                                                    int(first > 0), 0, ancillary, 0))
        before = header.raw
        q.push(10, 20, sock.fileno(), buf=addr(header), length=1, flags=32,
               ioprio=2, op_flags=flags, buf_index=group)
        assert q.submit(1, 1) == 1
        for n, bits in expected:
            got = q.pop()
            assert got == (20, n, bits), (got, expected)
        assert q.read(q.cq[1]) == q.read(q.cq[0]) and header.raw == before

    def bid(i, more=True):
        return ((111 + i) << 16) | (3 if more else 1)

    try:
        provide(3, 80)
        if external:
            receive(28, 24, (-errno.EOPNOTSUPP, 0))
            return
        for payload in (b"xyz", b"1234567890abcde", b""):
            sock.sendto(payload, sock.getsockname())
        receive(28, 24, (-errno.EFAULT, 0), first=67)
        receive(28, 0x80000000, (-errno.EOVERFLOW, 0))
        receive(28, 24, (71, bid(0)), (80, bid(1)), (68, bid(2, False)), flags=64 | socket.MSG_TRUNC)
        for i, payload in enumerate((b"xyz", b"1234567890abcde", b"")):
            record = struct.pack("=4I", len(source), 24, len(payload), 32 if i == 1 else 0)
            record += source.ljust(28, b"@") + control.ljust(24, b"@") + payload[:12]
            assert target.raw[i*80:i*80+80] == record.ljust(80, b"@"), (target.raw, record)
        # Truncated peer name, unaligned ancillary area, short payload.
        provide(3, 40)
        for data in (b"xyzz", b"abc"):
            sock.sendto(data, sock.getsockname())
        receive(4, 17, (40, bid(0)), (40, bid(1)), (-errno.EAGAIN, 0))
        for i, payload in enumerate((b"xyz", b"abc")):
            record = struct.pack("=4I", len(source), 17, 3, 40 if i == 0 else 8)
            record += source[:4] + struct.pack("=Q", 17) + control[8:17] + payload
            assert target.raw[i*40:i*40+40] == record
        sock.sendto(b"end", sock.getsockname())
        receive(0, 0, (19, bid(2)), (-errno.ENOBUFS, 0))
        assert target.raw[80:99] == struct.pack("=4I", 0, 0, 3, 8) + b"end"
        # One scratch allocation handles different capacities. A short
        # packet after a full one must leave the rest of its slot intact.
        with mmap.mmap(-1, 3*65536, flags=mmap.MAP_PRIVATE) as area:
            area[:] = b"@" * len(area)
            base = addr(c.c_char.from_buffer(area))
            targets = [(0, 65536), (65536, 65536), (2*65536+4096-70, 77)]
            # Three legacy ranges in one group, each with a different ID.
            for i, (pos, length) in enumerate(targets):
                q.push(31, 1, 1, buf=base+pos, length=length, offset=111+i, buf_index=group)
                assert q.submit(1, 1) == 1 and q.pop() == (1, 0, 0)
            data = (bytes(range(256)) * 250, b"x", b"hello world")
            for packet in data:
                sock.sendto(packet, sock.getsockname())
            receive(28, 24, (64068, bid(0)), (69, bid(1)), (77, bid(2)), (-errno.ENOBUFS, 0),
                    flags=64 | socket.MSG_TRUNC)
            for i, (pos, length) in enumerate(targets):
                status = struct.pack("=4I", len(source), 24, len(data[i]), 32 if i == 2 else 0)
                record = status + source.ljust(28, b"@") + control.ljust(24, b"@") + data[i]
                assert area[pos:pos+length] == record[:length].ljust(length, b"@")
    finally:
        q.close()
        sock.close()


if __name__ == "__main__":
    for family, host in [(2, "127.0.0.1"), (10, "::1")]:
        multishot(family, host, sys.argv[1:] == ["guest"], sys.argv[1:] == ["host"])
        messages(family, host, sys.argv[1:] == ["host"])
    os.write(1, b"multishot datagrams\n")
