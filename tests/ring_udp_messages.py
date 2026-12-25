"""Check UDP SENDMSG and RECVMSG with Linux's amd64 msghdr ABI."""
import ctypes as c
import errno
import mmap
import os
import socket
import struct
import sys

if "Ring" not in globals():
    from uring import CQE32, SQE128, Ring, addr


def test_messages(family, address, guest):
    ring = Ring(8, CQE32 | SQE128)
    udp = socket.socket(family, socket.SOCK_DGRAM)
    udp.bind((address, 0))
    udp.connect(udp.getsockname())
    udp.setblocking(False)
    peer = c.create_string_buffer(40)
    header = c.create_string_buffer(56)
    payload = c.create_string_buffer(128)
    source = addr(payload)
    vectors = (c.c_ulong * 8)(source, 4, 0, 0, source + 11, 3, source + 24, 5)
    size = 16 if family == 2 else 28
    raw = struct.pack("=H", family) + struct.pack("!H", udp.getsockname()[1])
    expected = raw + (socket.inet_aton(address) + bytes(8) if family == 2 else
                      bytes(4) + socket.inet_pton(10, address) + bytes(4))

    def layout(cap=0, name=0, count=4, table=addr(vectors), control=0, length=0):
        struct.pack_into("=QI4xQQQQI", header, 0, name, cap, table, count, control, length, 0x1122)

    def msg(op, result, flags=64, select=False, value=addr(header), bid=None, ioprio=0):
        ring.push(op, 25, udp.fileno(), buf=value, length=1, flags=32 if select else 0,
                  op_flags=flags, buf_index=12 if select else 0, ioprio=ioprio)
        assert ring.submit(1, 1) == 1
        got = ring.pop()
        assert got == (25, result, (bid << 16 | 1) if bid is not None else 0), (got, result, bid)

    def returned(cap, flags):
        assert struct.unpack_from("=I", header.raw, 8) == (cap,)
        assert struct.unpack_from("=QI", header.raw, 40) == (0, flags)

    try:
        layout()
        msg(10, -errno.EAGAIN)
        returned(0, 0x1122)
        payload.raw = bytes(range(128))
        original = bytes(payload)
        msg(9, -errno.EAGAIN, ioprio=1)
        msg(10, -errno.EAGAIN)
        msg(9, 12, flags=0, ioprio=1)
        msg(10, -errno.EAGAIN, ioprio=1)
        returned(0, 0x1122)
        msg(10, 12, flags=0, ioprio=1)
        returned(0, 0)
        assert bytes(payload) == original
        msg(9, 12)
        assert udp.recv(4096) == original[:4] + original[11:14] + original[24:29]
        # An unreadable msghdr cancels the previous SENDMSG at prep.
        ring.push(9, 30, udp.fileno(), buf=addr(header), length=1, flags=4)
        ring.push(10, 31, udp.fileno(), buf=1, length=1, op_flags=64)
        assert ring.submit(2, 2) == 2
        assert sorted([ring.pop(), ring.pop()]) == [(30, -errno.ECANCELED, 0), (31, -errno.EFAULT, 0)]
        msg(10, -errno.EAGAIN)
        layout(table=1)
        msg(9, -errno.EFAULT)
        msg(10, -errno.EFAULT)
        layout(count=0)
        msg(9, 0)
        assert udp.recv(16) == b""
        packet = b"0123456789abcdefgh"
        udp.send(packet)
        for cap in (0, 1, 3, size - 1, size, 40):
            peer.raw = b"!" * 40
            layout(cap, addr(peer))
            msg(10, len(packet), 64 | socket.MSG_TRUNC | socket.MSG_PEEK)
            returned(size, socket.MSG_TRUNC)
            assert peer.raw == expected[:cap].ljust(40, b"!")
            assert payload.raw[:4] == packet[:4] and payload.raw[4:11] == original[4:11]
            assert payload.raw[11:14] == packet[4:7] and payload.raw[24:29] == packet[7:12]
        layout(17)
        msg(10, 12)
        returned(17, socket.MSG_TRUNC)
        assert peer.raw[size:] == b"!" * (40 - size)
        udp.send(b"")
        layout(40, addr(peer))
        msg(10, 0)
        returned(size, 0)

        # A single length or no iovec can select a provided buffer.
        ring.push(31, 41, 2, 80, source, 8, buf_index=12)
        assert ring.submit(1, 1) == 1 and ring.pop() == (41, 0, 0)
        layout(count=2)
        msg(10, -errno.EINVAL, select=True)
        layout(count=1)
        msg(10, -errno.EAGAIN, select=True)
        udp.send(b"before")
        msg(10, 4, select=True, bid=80)
        returned(0, socket.MSG_TRUNC)
        udp.send(b"after")
        layout(40, addr(peer), count=0, table=0)
        msg(10, 5, select=True, bid=81)
        returned(size, 0)
        assert payload.raw[:4] == b"befo" and payload.raw[8:13] == b"after"
        assert peer.raw[:size] == expected
        # Match Linux control layout, down to untouched alignment bytes.
        level, options = (0, (8, 12, 13, 20)) if family == 2 else (41, (49, 51, 66, 74))
        for opt in options:
            udp.setsockopt(level, opt, 1)
        udp.setsockopt(level, 2 if family == 2 else 16, 47)
        udp.setsockopt(level, 1 if family == 2 else 67, 8)
        udp.send(b"control")
        ip = socket.inet_pton(family, address)
        index = struct.pack("=I", socket.if_nametoindex("lo"))
        ttl = struct.pack("=I", 47)
        records = ([(8, index + ip + ip), (2, ttl), (1, b"\x08")] if family == 2 else
                   [(50, ip + index), (52, ttl), (67, struct.pack("=I", 8))])
        records.append((options[-1], expected))
        control = c.create_string_buffer(144)
        for n in range(len(control) + 1):
            control.raw = b"!" * len(control)
            layout(40, addr(peer), control=addr(control), length=n)
            msg(10, 7, flags=socket.MSG_DONTWAIT | socket.MSG_PEEK)
            want, used, flags = bytearray(b"!" * len(control)), 0, 0
            for kind, data in records:
                remain = n - used
                if remain < 16 + len(data):
                    flags = socket.MSG_CTRUNC
                if remain < 16:
                    break
                length = min(remain, 16 + len(data))
                want[used:used+length] = (struct.pack("=QII", length, level, kind) + data)[:length]
                used += min(remain, socket.CMSG_SPACE(len(data)))
            assert control.raw == want, (family, n, control.raw, want)
            assert struct.unpack_from("=QI", header, 40) == (used, flags), (family, n, used, flags)
        assert udp.recv(16) == b"control"
        for opt in options:
            udp.setsockopt(level, opt, 0)

        # Override the connected peer for one send without changing it.
        with socket.socket(family, socket.SOCK_DGRAM) as other:
            other.bind((address, 0))
            other.setblocking(False)
            peer.raw = expected[:2] + struct.pack("!H", other.getsockname()[1]) + expected[4:]
            layout(size, addr(peer))
            msg(9, 12)
            assert other.recvfrom(32) == (payload.raw[:4] + payload.raw[11:14] + payload.raw[24:29],
                                          udp.getsockname())
            assert udp.getpeername() == udp.getsockname()
            layout(size, 1)
            msg(9, -errno.EFAULT)
        # A cross-page first vector and a one-page second vector share
        # the same packet. Preserve the gap and the unused suffix.
        with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE) as area:
            area[:] = b"#" * len(area)
            ptr = addr(c.c_char.from_buffer(area))
            split = (c.c_ulong * 4)(ptr+4092, 15, ptr+6100, 64)
            layout(count=2, table=addr(split))
            udp.send(bytes(range(40)))
            msg(10, 40)
            assert area[:] == (b"#" * 4092 + bytes(range(15)) + b"#" * (6100-4107)
                               + bytes(range(15, 40)) + b"#" * (8192-6125))
            # Later payload ranges and the peer address can overwrite
            # earlier packet bytes. The returned fields come last.
            split[:] = (ptr+40, 32, ptr+36, 32)
            layout(16, ptr+48, count=2, table=addr(split))
            udp.send(bytes(range(64)))
            msg(10, 64)
            returned(size, 0)
            assert area[36:72] == bytes(range(32, 44)) + expected[:16] + bytes(range(60, 64)) + bytes(range(28, 32))
            lib = c.CDLL(None)
            assert lib.mprotect(c.c_void_p(ptr+4096), 4096, 1) == 0
            try:
                # The first part is writable, the second one faults.
                # Linux consumes the packet without updating the name.
                split[:] = (ptr+64, 4, ptr+5000, 64)
                layout(40, addr(peer), count=2, table=addr(split))
                udp.send(b"first then fail")
                msg(10, -errno.EFAULT)
                assert area[64:68] == b"firs" and area[5000:5011] == b"#" * 11
                returned(40, 0x1122)
                split[:] = (ptr+5000, 64, ptr+64, 4)
                udp.send(b"read-only")
                msg(10, -errno.EFAULT)
                assert area[5000:5009] == b"#" * 9
                msg(10, -errno.EAGAIN)
            finally:
                assert lib.mprotect(c.c_void_p(ptr+4096), 4096, 3) == 0
        if guest:
            peer[4 if family == 2 else 8] = 255
            layout(size, addr(peer))
            msg(9, -errno.EOPNOTSUPP)
            layout(count=65)
            msg(9, -errno.EMSGSIZE)
            msg(10, -errno.EMSGSIZE)
            layout(control=1, length=16)
            msg(9, -errno.EOPNOTSUPP)
            msg(10, -errno.EAGAIN)
            layout()
            msg(10, -errno.EAGAIN)
    finally:
        udp.close()
        ring.close()


if __name__ == "__main__":
    for family, address in ((2, "127.0.0.1"), (10, "::1")):
        test_messages(family, address, sys.argv[1:] == ["guest"])
    os.write(1, b"udp messages\n")
