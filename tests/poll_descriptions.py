"""A repeat poll rechecks open descriptions and samples current readiness."""
import ctypes as c
import os
import select
import socket
import time

lib = c.CDLL(None, use_errno=True)
IN, OUT, HUP, BAD = select.POLLIN, select.POLLOUT, select.POLLHUP, select.POLLNVAL


def check(entries, n=1, nr=7):
    fields = [fd | (mask << 32) for fd, mask, _ in entries]
    expected = [answer for _, _, answer in entries]
    timeout = (c.c_long * 2)()
    for i in range(n):
        rows = (c.c_ulong * len(entries))(*(v | (0xdead - i) << 48 for v in fields))
        got = lib.syscall(nr, rows, len(entries), 0 if nr == 7 else timeout, None, 8)
        assert got == sum(bool(x) for x in expected), (got, c.get_errno(), entries)
        assert [x & 0xffffffffffff for x in rows] == fields
        assert [x >> 48 for x in rows] == expected, (list(rows), expected)


first, second = os.eventfd(1), os.eventfd(0)
alias = os.dup(first)
check([(alias, IN, IN)], 6)
os.dup2(second, alias)
check([(alias, IN, 0)], 5)
os.eventfd_write(second, 1)
check([(alias, IN, IN)], nr=271)
assert os.eventfd_read(alias) == 1
check([(alias, IN, 0)])
os.close(alias)
check([(alias, IN, BAD)])
alias = os.dup(first)
check([(alias, IN, IN)] * 8, 6)
assert os.eventfd_read(first) == 1
check([(alias, IN, 0)] * 8, nr=271)

reader, writer = os.pipe()
check([(reader, IN, 0), (writer, OUT, OUT)], 6)
os.write(writer, b"x")
check([(reader, IN, IN), (writer, OUT, OUT)])
os.close(writer)
assert os.read(reader, 1) == b"x"
check([(reader, IN, HUP), (writer, OUT, BAD)])
os.close(reader)

timer = os.timerfd_create(time.CLOCK_MONOTONIC)
check([(timer, IN, 0)], 5)
os.timerfd_settime_ns(timer, initial=1)
assert os.read(timer, 8) == (1).to_bytes(8, "little")
check([(timer, IN, 0)])

tx, rx = socket.socketpair()
with tx, rx:
    check([(rx.fileno(), IN, 0), (first, IN, 0)], 6)
    tx.sendall(b"!")
    check([(rx.fileno(), IN, IN), (first, IN, 0)])
    assert rx.recv(1) == b"!"
    check([(rx.fileno(), IN, 0), (first, IN, 0)])
    tx.close()
    check([(rx.fileno(), IN, IN | HUP), (first, IN, 0)])
