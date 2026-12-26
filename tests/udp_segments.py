"""UDP segmentation and coalescing for socket options and per-message controls."""
import ctypes as c
import errno
import os
import socket
import struct

UDP, SEGMENT, GRO = 17, 103, 104
runtime = os.uname().release.endswith("-bvisor")


def invalid(call, expected=errno.EINVAL):
    try:
        call()
    except OSError as error:
        assert error.errno == expected, (expected, error)
    else:
        raise AssertionError("invalid UDP request accepted")


def segments(width):
    return [(UDP, SEGMENT, struct.pack("H", width))]


def batch(sender, reader):
    # One notification processes at most 128 segments. A subsequent
    # batch entry stays untouched after that entire budget is spent.
    body = c.create_string_buffer(bytes(range(128)))
    iov = c.create_string_buffer(struct.pack("QQ", c.addressof(body), 128))
    batch = c.create_string_buffer(128)
    for offset in (0, 64):
        struct.pack_into("8Q", batch, offset, 0, 0, c.addressof(iov), 1, 0, 0, 0, 0xfeed)
    sender.setsockopt(UDP, SEGMENT, 1)
    n = c.CDLL(None, use_errno=True).sendmmsg(sender.fileno(), batch, 2, 0)
    assert n == (1 if runtime else 2)
    assert struct.unpack_from("I", batch, 56)[0] == 128
    assert struct.unpack_from("I", batch, 120)[0] == (0xfeed if n == 1 else 128)
    for _ in range(n):
        data, controls, flags, _ = reader.recvmsg(128, 64)
        assert data == bytes(range(128)) and flags == 0
        assert controls == [(UDP, GRO, struct.pack("I", 1))]


def exercise(sender, reader):
    assert sender.getsockopt(UDP, SEGMENT) == reader.getsockopt(UDP, GRO) == 0
    for kind in (SEGMENT, GRO):
        invalid(lambda: sender.setsockopt(UDP, kind, b"xx"))
    for size in (-1, 65536):
        invalid(lambda: sender.setsockopt(UDP, SEGMENT, size))
    invalid(lambda: sender.sendmsg([b"x"], [(UDP, SEGMENT, struct.pack("I", 2))]))
    invalid(lambda: sender.sendmsg([b"x" * 129], segments(1)))
    invalid(lambda: reader.recv(1, socket.MSG_DONTWAIT), errno.EAGAIN)

    sender.setsockopt(UDP, SEGMENT, 3)
    with sender.dup() as alias:
        assert alias.getsockopt(UDP, SEGMENT) == 3
        assert alias.send(b"1234567") == 7
        assert alias.sendmsg([b"cl", b"ear"], segments(0)) == 5
        assert alias.sendmsg([b"aa", b"bbb"], segments(2)) == 5
    assert sender.getsockopt(UDP, SEGMENT) == 3
    for expected in (b"123", b"456", b"7", b"clear", b"aa", b"bb", b"b"):
        data, ancillary, flags, source = reader.recvmsg(8, 64)
        assert data == expected and not ancillary and not flags, (expected, data, ancillary, flags)
        assert source == sender.getsockname()

    reader.setsockopt(UDP, GRO, -1)
    assert reader.getsockopt(UDP, GRO) == 1
    assert sender.send(b"") == 0
    assert sender.send(b"abc") == 3
    assert sender.send(b"1234567") == 7
    for expected in (b"", b"abc"):
        assert reader.recvmsg(16, 128)[:3] == (expected, [], 0)
    assert reader.recvmsg(3, 0, socket.MSG_PEEK)[:3] == (
        b"123", [], socket.MSG_TRUNC | socket.MSG_CTRUNC)
    assert reader.recvmsg(16, 64)[:3] == (b"1234567", [(UDP, GRO, struct.pack("I", 3))], 0)

    assert sender.send(b"1234567") == 7
    reader.setsockopt(UDP, GRO, 0)
    assert reader.recvmsg(16, 64)[:3] == (b"1234567", [], 0)
    reader.setsockopt(UDP, GRO, 1)
    batch(sender, reader)
    invalid(lambda: reader.recv(1, socket.MSG_DONTWAIT), errno.EAGAIN)
    reader.setsockopt(UDP, GRO, 0)

    # Per-packet queue charges still apply to every split datagram.
    reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    assert sender.send(bytes(range(128))) == 128
    received = []
    while True:
        try:
            received.append(reader.recv(2, socket.MSG_DONTWAIT))
        except BlockingIOError:
            break
    assert 0 < len(received) < 128 and received == [bytes([i]) for i in range(len(received))]


for af, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(af, 2) as tx, socket.socket(af, 2) as rx:
        rx.bind((address, 0))
        tx.connect(rx.getsockname())
        exercise(tx, rx)

if runtime:
    with socket.socket() as stream, socket.socket(socket.AF_UNIX, 2) as other:
        for kind in (SEGMENT, GRO):
            invalid(lambda: stream.setsockopt(UDP, kind, 1), errno.ENOPROTOOPT)
            invalid(lambda: stream.getsockopt(UDP, kind), errno.ENOPROTOOPT)
            invalid(lambda: other.setsockopt(UDP, kind, 1), errno.EPERM)
            invalid(lambda: other.getsockopt(UDP, kind), errno.EPERM)

print("UDP segmentation passed")
