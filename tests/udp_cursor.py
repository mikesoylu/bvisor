"""Linux/amd64 UDP SO_PEEK_OFF including shared cursors and empty packets."""

import ctypes as c
import errno
import os
import select
import signal
import socket as s
import struct
import sys
import time

lib = c.CDLL(None, use_errno=True)
peek = s.MSG_PEEK
trunc = s.MSG_TRUNC
cursor = 42
signal.alarm(15)


def send(tx, data):
    assert tx.send(data) == len(data)


def offset(rx, value):
    actual = rx.getsockopt(s.SOL_SOCKET, cursor)
    assert actual == value, (actual, value)


def empty(rx):
    try:
        rx.recv(16, peek | s.MSG_DONTWAIT)
    except BlockingIOError:
        return
    raise AssertionError("unexpected data at cursor")


def batch(rx):
    rows = c.create_string_buffer(4 * 64)
    vec = c.create_string_buffer(4 * 16)
    data = c.create_string_buffer(4 * 2)
    for i in range(4):
        struct.pack_into("QQ", vec, 16 * i, c.addressof(data) + 2 * i, 2)
        struct.pack_into("QQ", rows, 64 * i + 16, c.addressof(vec) + 16 * i, 1)
    n = lib.recvmmsg(rx.fileno(), rows, 4, peek | s.MSG_DONTWAIT, None)
    assert n == 3, (n, c.get_errno())
    assert data.raw[:6] == b"abbccd", data.raw
    assert [struct.unpack_from("I", rows, 64 * i + 56)[0] for i in range(n)] == [2, 2, 2]


def packets(rx, tx):
    rx.setblocking(False)
    with rx.dup() as alias:
        for value in (-1, -2147483648, -2, 0, 4, 2147483647, -1):
            alias.setsockopt(1, cursor, value)
            offset(rx, value)
        assert rx.getsockopt(1, cursor, 1) == b"\xff"
        for length, error in ((2, errno.EINVAL), (4, errno.EFAULT)):
            assert lib.setsockopt(rx.fileno(), 1, cursor, c.c_void_p(1), length) == -1
            assert c.get_errno() == error
        offset(alias, -1)
        send(tx, b"abcd")
        send(tx, b"efgh")
        assert alias.recv(1, peek) == rx.recv(1, peek) == b"a"
        rx.setsockopt(1, cursor, 1)
        first, second = bytearray(1), bytearray(1)
        n, _, flags, address = alias.recvmsg_into([first, second], 0, peek)
        assert (n, flags, first + second, address) == (2, trunc, b"bc", tx.getsockname())
        offset(rx, 3)
        assert rx.recvmsg(3, 0, peek)[::2] == (b"d", 0)
        offset(alias, 4)
        assert alias.recvfrom(3, peek) == (b"efg", tx.getsockname())
        offset(rx, 7)
        assert rx.recv(2, peek) == b"h"
        empty(alias)
        assert select.select([rx], [], [], 0)[0] == [rx]
        assert os.read(alias.fileno(), 2) == b"ab"
        offset(rx, 6)
        empty(rx)
        rx.setsockopt(1, cursor, 2)
        buf = bytearray(1)
        n, _, flags, _ = rx.recvmsg_into([buf], 0, peek | trunc)
        assert (n, flags, buf) == (4, trunc, b"g")
        offset(alias, 6)
        assert rx.recvmsg_into([buf], 0, trunc)[0] == 4
        offset(alias, 2)
        send(tx, b"aaaa")
        assert lib.recv(rx.fileno(), c.c_void_p(1), 2, peek) == -1 and c.get_errno() == errno.EFAULT
        offset(rx, 2)
        assert alias.recv(2, peek) == b"aa"
        assert rx.recv(4) == b"aaaa"
        offset(alias, 0)

        for item in (b"", b"", b"aa", b"", b"bbcc", b"d"):
            send(tx, item)
        assert rx.recv(1, peek) == b""
        assert alias.recv(1, peek) == b""
        assert alias.recv(1, peek) == b"a"
        assert rx.recv(1, peek) == b"a"
        assert rx.recv(1, peek) == b""
        offset(rx, 2)
        rx.setsockopt(1, cursor, 1)
        assert alias.recv(1, peek) == b"a"
        assert rx.recv(2, peek) == b"bb"
        offset(rx, 4)
        for item in (b"", b"", b"aa", b"", b"bbcc", b"d"):
            assert rx.recv(10) == item
        offset(alias, 0)
        for item in (b"abbc", b"cd"):
            send(tx, item)
        batch(rx)
        offset(alias, 6)
        empty(alias)
        assert alias.recv(4) == b"abbc" and rx.recv(8) == b"cd"
        offset(rx, 0)


def blocking(rx, tx):
    rx.setblocking(True)
    rx.setsockopt(1, cursor, 5)
    send(tx, b"aa")
    rx.setsockopt(1, s.SO_RCVTIMEO, struct.pack("ll", 0, 30000))
    start = time.monotonic()
    try:
        rx.recv(1, peek)
    except BlockingIOError:
        assert time.monotonic() - start >= .01
    else:
        raise AssertionError("cursor timeout")
    rx.setsockopt(1, s.SO_RCVTIMEO, struct.pack("ll", 3, 0))
    pid = os.fork()
    if not pid:
        time.sleep(.04)
        send(tx, b"bb")
        time.sleep(.02)
        send(tx, b"cdef")
        os._exit(0)
    assert rx.recv(4, peek) == b"def"
    offset(rx, 8)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert [rx.recv(8) for _ in range(3)] == [b"aa", b"bb", b"cdef"]
    offset(rx, 0)


if "--sandbox" in sys.argv:
    # Sandbox policy permits this setting only on Blood datagrams.
    for family in (s.AF_UNIX, s.AF_INET, s.AF_INET6):
        with s.socket(family, s.SOCK_STREAM) as stream:
            for check in (lambda: stream.getsockopt(1, cursor), lambda: stream.setsockopt(1, cursor, 0)):
                try:
                    check()
                except OSError as e:
                    assert e.errno == errno.EPERM, (family, e)
                else:
                    raise AssertionError(("stream cursor", family))

for family, host in ((s.AF_INET, "127.0.0.1"), (s.AF_INET6, "::1")):
    with s.socket(family, 2) as rx, s.socket(family, 2) as tx:
        rx.bind((host, 0))
        tx.connect(rx.getsockname())
        offset(rx, -1)
        packets(rx, tx)
        blocking(rx, tx)
print("UDP cursors passed")
