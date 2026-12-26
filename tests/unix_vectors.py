"""Unix vector limits, partial streams and atomic records."""
import ctypes as c
import errno
import os
import select
import socket

libc = c.CDLL(None, use_errno=True)
now = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
sandbox = os.uname().release.endswith("-bvisor")
limit = 262144
body = bytes(range(256)) * 2048
source = c.create_string_buffer(body)
base = c.addressof(source)


def attempt(tx, *parts):
    vectors = (c.c_uint64 * (2 * len(parts)))(*(v for pair in parts for v in pair))
    header = (c.c_uint64 * 7)(0, 0, c.addressof(vectors), len(parts), 0, 0, 0)
    n = libc.sendmsg(tx.fileno(), header, now)
    return n if n >= 0 else -c.get_errno()


def empty(rx):
    assert not select.select([rx], [], [], 0)[0]


def received(rx, data):
    assert rx.recv(len(data), socket.MSG_WAITALL | socket.MSG_DONTWAIT) == data
    empty(rx)


def large_rights(tx, rx):
    reader, writer = os.pipe()
    pins = []
    try:
        os.write(writer, b"pipe")
        n = socket.send_fds(tx, [body[:131089], body[131089:limit]], [reader], now)
        assert n == limit
        copied, pins, _, _ = socket.recv_fds(rx, limit, 1, now)
        assert copied == body[:len(copied)] and len(pins) == 1
        assert os.read(pins[0], 4) == b"pipe"
        if len(copied) < limit:
            assert tx.type == socket.SOCK_STREAM
            received(rx, body[len(copied):limit])
        else:
            empty(rx)
    finally:
        for fd in pins + [reader, writer]:
            os.close(fd)


def batch(tx, rx):
    # A short first stream entry must stop before the second message.
    vector = (c.c_uint64 * 4)(base, 42000, base + 42000, len(body) - 42000)
    other = (c.c_uint64 * 2)(base, 1)
    headers = (c.c_uint64 * 16)(0, 0, c.addressof(vector), 2, 0, 0, 0, 0,
                                0, 0, c.addressof(other), 1, 0, 0, 0, 99)
    assert libc.sendmmsg(tx.fileno(), headers, 2, now) == 1, c.get_errno()
    n = headers[7]
    assert 0 < n < len(body) and headers[15] == 99
    if sandbox:
        assert n == limit, n
    received(rx, body[:n])


for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
    tx, rx = socket.socketpair(type=kind)
    with tx, rx:
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, limit // 2 + 1024)
        assert tx.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) >= limit + 32
        vectors = [body[i:i + 1] for i in range(1024)]
        assert tx.sendmsg(vectors, [], now) == 1024
        received(rx, body[:1024])
        contiguous = memoryview(body)
        assert tx.sendmsg([contiguous[i:i + 1] for i in range(1024)], [], now) == 1024
        received(rx, body[:1024])
        assert attempt(tx, *((base, 1) for _ in range(1025))) == -errno.EMSGSIZE
        assert libc.sendmsg(tx.fileno(), None, now) == -1 and c.get_errno() == errno.EFAULT
        assert attempt(tx, (base, 2), (0, 1)) == -errno.EFAULT
        assert attempt(tx, (base, 2), (base, -1)) == -errno.EINVAL
        assert attempt(tx, (base, len(body)), (-1, 1)) == -errno.EFAULT
        empty(rx)
        for size in (131088, 131089, 196608, 212960, limit):
            assert attempt(tx, (base, size)) == size
            received(rx, body[:size])
        assert tx.sendmsg([body[:80000], b'', body[80000:limit]], [], now) == limit
        received(rx, body[:limit])
        large_rights(tx, rx)
        invalid = attempt(tx, (base, 196608), (0, 1))
        if kind == socket.SOCK_STREAM:
            assert 0 < invalid <= 196608
            received(rx, body[:invalid])
        else:
            assert invalid == -errno.EFAULT
            empty(rx)
        broken = attempt(tx, (base, 65536), (0, 1))
        if kind == socket.SOCK_STREAM:
            assert 0 < broken <= 65536, broken
            received(rx, body[:broken])
            batch(tx, rx)
        else:
            assert broken == -errno.EFAULT
            assert attempt(tx, (base, len(body))) == -errno.EMSGSIZE
            if sandbox:
                assert attempt(tx, (base, limit + 1)) == -errno.EMSGSIZE
            empty(rx)
print("Unix vector checks passed")
