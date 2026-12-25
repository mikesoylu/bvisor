"""Compare private UDP io_uring transfers with native Linux."""
import ctypes as c
import errno
import mmap
import os
import socket
import struct
import sys

if "Ring" not in globals():
    from uring import CQE32, NO_SQARRAY, SQE128, Ring, addr, syscall


def datagrams(guest, checkpoint=None):
    q = Ring(8, CQE32 | NO_SQARRAY | SQE128)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    mem = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
    target = c.create_string_buffer(65536)
    base, dst = addr(c.c_char.from_buffer(mem)), addr(target)
    group = 412

    def one(want, op=27, fd=sock.fileno(), flags=0, op_flags=socket.MSG_DONTWAIT,
            length=32, buf=dst, cflags=0, **fields):
        q.push(op, 34, fd, length=length, buf=buf, flags=flags, op_flags=op_flags, **fields)
        assert q.submit(1, 1) == 1
        got = q.pop()
        assert got == (34, want, cflags), (got, want, cflags, op, flags, op_flags, length, fields)

    def send(payload):
        assert sock.sendto(payload, sock.getsockname()) == len(payload)

    def head():
        args = (c.c_uint32 * 10)(group)
        syscall(427, q.fd, 26, addr(args), 1)
        return args[1]

    def selected(want, bid=None, more=False, **fields):
        flags = 0 if bid is None else (bid << 16) | (17 if more else 1)
        one(want, flags=32, buf_index=group, cflags=flags, buf=0, **fields)

    try:
        # A selected buffer is reusable after EAGAIN, zero bytes or a
        # failed copy. PEEK copies a packet without consuming it.
        one(0, 31, 3, op_flags=0, length=8, offset=11, buf_index=group)
        selected(-errno.EAGAIN)
        send(b"")
        selected(0)
        send(b"hello world")
        selected(-errno.EAGAIN, ioprio=1)
        assert target.raw[:8] == bytes(8)
        selected(5, 11, length=5, op_flags=socket.MSG_PEEK)
        selected(11, 12, length=0, op_flags=socket.MSG_TRUNC)
        assert target.raw[:16] == b"hello\0\0\0hello wo"
        send(b"!")
        selected(1, 13)
        assert target.raw[16:17] == b"!"
        send(b"pending")
        selected(-errno.EAGAIN, ioprio=1)
        selected(-errno.ENOBUFS)
        assert sock.recv(16) == b"pending"
        # Incremental entries advance by bytes actually copied. Preserve
        # the head, partially consumed entry and next datagram on restore.
        struct.pack_into("=QIHHQIH", mem, 0, dst, 12, 7, 2, dst + 12, 9, 8)
        args = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, group, 2))
        syscall(427, q.fd, 22, addr(args), 1)
        send(b"abc")
        selected(3, 7, True)
        assert head() == 0 and struct.unpack_from("=QI", mem) == (dst + 3, 9)
        send(b"0123456789")
        if checkpoint is not None:
            checkpoint()
        selected(10, 7, True, length=4, op_flags=socket.MSG_TRUNC)
        assert head() == 0 and struct.unpack_from("=QI", mem) == (dst + 7, 5)
        send(b"defghijk")
        selected(5, 7)
        assert head() == 1 and target.raw[:12] == b"abc0123defgh"
        send(b"123456789")
        selected(9, 8)
        assert head() == 2
        args = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
        syscall(427, q.fd, 23, addr(args), 1)

        one(-errno.EAGAIN)
        one(-errno.EBADF, fd=-1)
        one(-errno.ENOTSOCK, fd=q.fd)
        one(-errno.EINVAL, offset=1)
        one(-errno.EINVAL, file_index=1)
        one(-errno.EINVAL, length=1 << 31)
        send(b"invalid")
        one(-errno.EFAULT, buf=1)
        one(-errno.EAGAIN)
        send(b"zero capacity")
        one(0, length=0)
        one(-errno.EAGAIN)
        for family, host, limit in ((2, "127.0.0.1", 65507), (10, "::1", 65527)):
            with socket.socket(family, socket.SOCK_DGRAM) as udp:
                udp.bind((host, 0))
                large = bytes(range(251)) * 260 + b"Z" * (limit - 251 * 260)
                udp.sendto(large, udp.getsockname())
                one(limit, fd=udp.fileno(), length=65536, op_flags=0)
                assert target.raw[:limit] == large
        for size, flags, follow in [(1, 0, 0), (1, 256, -125), (5, 256, 0), (6, 256, -125)]:
            send(b"x" * size)
            q.push(27, 72, sock.fileno(), buf=dst, length=5, flags=4, op_flags=flags)
            q.push(0, 73)
            assert q.submit(2, 2) == 2
            assert q.pop() == (72, min(size, 5), 0) and q.pop() == (73, follow, 0)
        one(-errno.EDESTADDRREQ, 26)
        # SEND uses addr2 and the low half of file_index for sendto.
        # The caller can supply a destination without connecting.
        for family, host in [(2, "127.0.0.1"), (10, "::1")]:
            with socket.socket(family, 2) as udp:
                udp.bind((host, 0))
                udp.setblocking(False)
                name = struct.pack("=H", family) + struct.pack("!H", udp.getsockname()[1])
                name += socket.inet_aton(host) + b"!" * 8 if family == 2 else (
                    bytes(4) + socket.inet_pton(10, host) + bytes(4))
                peer = c.create_string_buffer(name)
                before = target.raw[:32]
                one(32, 26, fd=udp.fileno(), offset=addr(peer), file_index=len(name))
                assert udp.recvfrom(64) == (before, udp.getsockname())
                one(0, 26, fd=udp.fileno(), offset=addr(peer), file_index=len(name), length=0, buf=0)
                assert udp.recv(64) == b""
                one(-errno.EFAULT, 26, fd=udp.fileno(), offset=1, file_index=len(name))
                one(-errno.EINVAL, 26, fd=udp.fileno(), offset=addr(peer), file_index=129)
                one(-errno.EINVAL, 26, fd=udp.fileno(), offset=addr(peer), file_index=3)
                one(-errno.EDESTADDRREQ, 26, fd=udp.fileno())
                # Address bytes are captured in prep, before a previous
                # receive in the same chain overwrites the sockaddr.
                udp.sendto(b"x"*len(name), udp.getsockname())
                q.push(27, 101, udp.fileno(), buf=addr(peer), length=len(name), flags=4, op_flags=64)
                q.push(26, 102, udp.fileno(), offset=addr(peer), buf=dst, length=32, file_index=len(name))
                assert q.submit(2, 2) == 2
                assert q.pop() == (101, len(name), 0) and q.pop() == (102, 32, 0)
                assert peer.raw[:len(name)] == b"x"*len(name) and udp.recv(64) == before
                if guest:
                    peer.raw = name + b"\0"
                    peer[4 if family == 2 else 8] = 255
                    one(-errno.EOPNOTSUPP, 26, fd=udp.fileno(), offset=addr(peer), file_index=len(name))
                    if family == 10:
                        peer.raw = name + b"\0"
                        peer[24] = 1
                        one(-errno.EOPNOTSUPP, 26, fd=udp.fileno(), offset=addr(peer), file_index=len(name))
        sock.connect(sock.getsockname())
        target.raw = b"ready"
        one(-errno.EAGAIN, 26, length=5, ioprio=1)
        one(-errno.EAGAIN)
        one(5, 26, length=5, ioprio=1, op_flags=0)
        target.raw = b"xxxxx"
        one(-errno.EAGAIN, ioprio=1)
        assert target.raw[:5] == b"xxxxx"
        one(5, ioprio=1, op_flags=0)
        assert target.raw[:5] == b"ready"
        one(-errno.EAGAIN)
        one(0, 26, length=0, buf=0)
        assert sock.recv(16) == b""
        one(-errno.EFAULT, 26, buf=1)
        one(-errno.EMSGSIZE, 26, length=65536)
        one(-errno.EAGAIN)
        payload = b"\xff\x00\xfe" * 21835 + b"ab"
        target.raw = payload
        one(len(payload), 26, length=len(payload), op_flags=socket.MSG_NOSIGNAL)
        assert sock.recv(65536) == payload
        # A successful SEND with skipped completion still precedes a
        # linked receive, and one eventfd notification follows the CQE.
        event = os.eventfd(0, os.EFD_NONBLOCK)
        try:
            handle = c.c_int(event)
            syscall(427, q.fd, 4, addr(handle), 1)
            q.push(26, 85, sock.fileno(), buf=dst, length=37, flags=4 | 64)
            q.push(27, 86, sock.fileno(), buf=dst + 64, length=40, op_flags=64)
            assert q.submit(2, 1) == 2 and q.pop() == (86, 37, 0)
            assert target.raw[64:101] == payload[:37] and os.eventfd_read(event) == 1
            syscall(427, q.fd, 5, 0, 0)
        finally:
            os.close(event)
        one(0, 31, 1, op_flags=0, length=8, offset=11, buf_index=group)
        one(8, 26, flags=32, length=3, buf_index=group, cflags=(11 << 16) | 1)
        assert sock.recv(16) == payload[:8]
        struct.pack_into("=QIHH", mem, 0, dst, 8, 7, 1)
        args = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, group, 2))
        syscall(427, q.fd, 22, addr(args), 1)
        one(-errno.EAGAIN, 26, flags=32, length=3, buf_index=group, ioprio=1)
        assert head() == 0 and struct.unpack_from("=QI", mem) == (dst, 8)
        one(3, 26, flags=32, length=3, buf_index=group, cflags=(7 << 16) | 17)
        assert sock.recv(16) == payload[:3] and head() == 0
        one(5, 26, flags=32, length=0, buf_index=group, cflags=(7 << 16) | 1)
        assert sock.recv(16) == payload[3:8] and head() == 1
        with socket.socket(10, 2) as ipv6:
            ipv6.bind(("::1", 0))
            ipv6.connect(ipv6.getsockname())
            one(31, 26, fd=ipv6.fileno(), length=31)
            assert ipv6.recv(32) == payload[:31]
        if guest:
            one(-errno.EINVAL, 26, offset=dst)
            one(-errno.EINVAL, 26, file_index=65536)
            one(-errno.EOPNOTSUPP, 26, op_flags=socket.MSG_MORE)
            q.push(27, 77, sock.fileno(), buf=dst, length=8)
            assert q.submit(1) == 1 and q.pop() == (77, -errno.EOPNOTSUPP, 0)
            one(-errno.EAGAIN, op_flags=socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
            left, right = socket.socketpair(type=socket.SOCK_DGRAM)
            with left, right:
                left.send(b"untouched")
                one(-errno.EOPNOTSUPP, fd=right.fileno())
                one(-errno.EOPNOTSUPP, 26, fd=left.fileno())
                assert right.recv(64) == b"untouched"
    finally:
        mem.close()
        sock.close()
        q.close()


def external_sockets():
    q = Ring(4)
    data = c.create_string_buffer(8)
    try:
        with socket.socket(2, 2) as udp:
            udp.setblocking(False)
            udp.bind(("127.0.0.1", 0))
            udp.connect(udp.getsockname())
            udp.send(b"kept")
            peer = c.create_string_buffer(struct.pack("=H", 2) + struct.pack("!H", udp.getsockname()[1])
                                          + socket.inet_aton("127.0.0.1") + bytes(8))
            q.push(26, 22, udp.fileno(), offset=addr(peer), file_index=16, buf=addr(data), length=8)
            assert q.submit(1, 1) == 1 and q.pop() == (22, -errno.EOPNOTSUPP, 0)
            for op, priority in ((27, 0), (26, 0), (27, 1), (26, 1)):
                q.push(op, 23, udp.fileno(), buf=addr(data), length=8, op_flags=64, ioprio=priority)
                assert q.submit(1, 1) == 1 and q.pop() == (23, -errno.EOPNOTSUPP, 0)
            assert udp.recv(16) == b"kept" and data.raw == bytes(8)
            try:
                udp.recv(16)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("unexpected packet")
    finally:
        q.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["host"]:
        external_sockets()
    else:
        datagrams(sys.argv[1:] == ["guest"] or "barrier" in globals(), globals().get("barrier"))
    os.write(1, b"ring datagrams\n")
