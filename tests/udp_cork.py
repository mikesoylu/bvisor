"""Unfinished UDP datagrams are per-description and bounded to one IP payload."""
import errno
import os
import select
import socket
import struct

UDP, CORK, SEGMENT = 17, 1, 103
MORE = socket.MSG_MORE
runtime = os.uname().release.endswith("-bvisor")


def quiet(*sockets):
    assert not select.select(sockets, [], [], 0)[0]


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family, 2) as tx, socket.socket(family, 2) as rx, socket.socket(family, 2) as other:
        rx.bind((host, 0))
        other.bind((host, 0))
        dst = rx.getsockname()
        rx.settimeout(2)
        assert tx.getsockopt(UDP, CORK) == 0
        with tx.dup() as alias:
            assert tx.sendto(b"part ", MORE, dst) == 5
            assert alias.sendmsg([b"a", b"b"], [], MORE, other.getsockname()) == 2
            quiet(rx, other)
            assert alias.send(b"c") == 1
            assert rx.recv(32) == b"part abc"
            quiet(rx, other)

            assert tx.sendto(b"", MORE, dst) == 0
            quiet(rx)
            assert tx.send(b"") == 0 and rx.recv(8) == b""
            assert tx.sendto(b"empty", MORE, dst) == 5
            alias.setsockopt(UDP, CORK, 0)
            assert rx.recv(8) == b"empty"

            tx.setsockopt(UDP, CORK, 2)
            assert alias.getsockopt(UDP, CORK) == 1
            assert tx.sendmsg([b"ab", b"c"], [(UDP, SEGMENT, struct.pack("H", 2))], 0, dst) == 3
            alias.setsockopt(UDP, SEGMENT, 4)
            assert alias.send(b"de") == 2
            quiet(rx)
            alias.setsockopt(UDP, CORK, 0)
            for chunk in (b"ab", b"cd", b"e"):
                assert rx.recv(8) == chunk
            tx.setsockopt(UDP, SEGMENT, 0)
            assert tx.getsockopt(UDP, CORK) == 0

        tx.connect(dst)
        payload = b"a" * (65507 if family == socket.AF_INET else 65527)
        assert tx.send(b"ab", MORE) == 2
        try:
            tx.send(payload)
            raise AssertionError("oversize unfinished datagram succeeded")
        except OSError as error:
            assert error.errno == errno.EMSGSIZE, error
        quiet(rx)
        assert tx.send(b"after") == 5 and rx.recv(16) == b"after"

        if runtime:
            # Keep the source port and checked destination until commit.
            assert tx.send(b"safe", MORE) == 4
            assert tx.connect_ex(other.getsockname()) == errno.EBUSY
            assert tx.send(b"") == 0 and rx.recv(8) == b"safe"
            quiet(other)
        assert tx.send(b"drop", MORE) == 4
        tx.close()
        quiet(rx, other)

print("UDP corking passed")
