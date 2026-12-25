"""RTM_GETNEIGH and bridge FDB on isolated loopback and point-to-point links."""
import errno
import socket
import struct
import sys


def nd(family, index=0, flags=0):
    return struct.pack("=B3xiHBB", family, index, 0, flags, 0)


def attr(tag, data):
    if isinstance(data, int):
        data = struct.pack("=I", data)
    return struct.pack("=HH", len(data) + 4, tag) + data + bytes(-len(data) % 4)


def check(body, error=0, *, dump=False):
    msg = struct.pack("=IHHII", 16 + len(body), 30, 0x301 if dump else 1, 927, 0) + body
    assert sock.send(msg) == len(msg)
    reply = sock.recv(65536)
    length, kind, flags, seq, pid, status = struct.unpack_from("=IHHIIi", reply)
    assert (length, kind, flags, seq, pid, status) == (
        len(reply) if dump else len(msg) + 20, 3 if dump else 2, 2 if dump else 0, 927,
        sock.getsockname()[0], -error), (body, dump, error, reply)
    if not dump:
        assert reply[20:20+len(msg)] == msg


with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
    sock.settimeout(2)
    for strict in (False, True):
        sock.setsockopt(270, 12, int(strict))
        invalid = errno.EINVAL if strict else 0
        for family in (0, 2, 10):
            check(nd(family), dump=True)
            check(nd(family, flags=8), dump=True)
            check(nd(family) + attr(8, 1) + attr(9, 999), dump=True)
            check(nd(family) + attr(8, 999), dump=True)
            check(nd(family) + attr(8, 1) * 2, dump=True)
            check(nd(family, 1), invalid, dump=True)
            check(nd(family, flags=2), invalid, dump=True)
            check(bytes([family]), invalid, dump=True)
            check(nd(family) + attr(1, 1), invalid, dump=True)
            check(nd(family) + attr(8, b"xy"), errno.ERANGE if strict else 0, dump=True)
            check(nd(family) + b"x", invalid, dump=True)
        check(nd(0), errno.EAFNOSUPPORT)
        for family, ip in ((2, "192.0.2.9"), (10, "2001:db8::9")):
            dest = attr(1, socket.inet_pton(family, ip))
            check(nd(family) + dest, errno.EINVAL)
            check(nd(family, 777) + dest, errno.ENODEV)
            check(nd(family, flags=8) + dest, errno.ENOENT)
            check(nd(family, 1), errno.EINVAL)
            check(nd(family, 1, 2) + dest, errno.EINVAL)
            check(nd(family, 1) + attr(1, bytes(5)), errno.EINVAL)
            check(nd(family, 1) + dest + attr(8, 1), errno.EINVAL)
            for index in ([1, 2] if sys.argv[1:] == ["sandbox"] else [1]):
                check(nd(family, index) + dest, errno.ENOENT)
                check(nd(family, index, 8) + dest, errno.ENOENT)
        mac = attr(2, b"\x02\0\0\0\0\x01")
        check(nd(7), dump=True)
        check(nd(7, 1), dump=True)
        check(nd(7, flags=8), invalid, dump=True)
        check(nd(7) + attr(8, 777), dump=True)
        check(nd(7) + attr(9, 777), errno.ENODEV if strict else 0, dump=True)
        check(nd(7) + mac, errno.ENODEV)
        check(nd(7, 777) + mac, errno.ENODEV)
        check(nd(7, 1), errno.EINVAL)
        check(nd(7, 1) + mac, errno.EINVAL)
        check(nd(7, 1, 2) + mac, errno.EOPNOTSUPP)
        check(nd(7) + mac + attr(9, 1), errno.EOPNOTSUPP)
        check(nd(7) + mac + attr(9, 777), errno.EINVAL)
