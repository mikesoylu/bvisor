"""Guest IP queue queries must describe the transport and its shared aliases."""

import ctypes
import errno
import os
import signal
import socket
import sys
import time


lib = ctypes.CDLL(None, use_errno=True)
READ, OUT, UNSENT = 0x541B, 0x5411, 0x894B


def query(sock, command, error=None):
    result = (ctypes.c_int * 2)(-1, 1234)
    fd = sock if isinstance(sock, int) else sock.fileno()
    rc = lib.syscall(16, fd, ctypes.c_ulong(command), result)
    assert result[1] == 1234
    if error:
        assert rc == -1 and ctypes.get_errno() == error and result[0] == -1, (
            command, rc, ctypes.get_errno(), result[0])
    else:
        assert rc == 0 and result[0] >= 0, (command, rc, ctypes.get_errno(), result[0])
    return result[0]


def empty(sock):
    for command in (OUT, UNSENT):
        assert query(sock, command) == 0
        assert lib.ioctl(sock.fileno(), command, 1) == -1 and ctypes.get_errno() == errno.EFAULT


def tcp(family, ip):
    with socket.socket(family) as listener, socket.socket(family) as tx:
        empty(listener)
        listener.bind((ip, 0))
        empty(listener)
        listener.listen()
        tx.connect(listener.getsockname())
        with listener.dup() as other:
            for command in (READ, OUT, UNSENT):
                query(other, command, errno.EINVAL)
        rx, _ = listener.accept()
        with rx, tx.dup() as other:
            empty(tx)
            empty(rx)
            tx.sendall(b"delivered")
            assert query(rx, READ) == 9
            # The first loopback segment can be acknowledged before
            # the receiver reads it. Allow time for a delayed ACK.
            limit = time.monotonic() + 1
            while query(other, OUT) and time.monotonic() < limit:
                time.sleep(.005)
            empty(other)
            if "filtered" in sys.argv:
                query(tx, 0x100005411, errno.EACCES)
            else:
                assert query(tx, 0x100005411) == 0
            assert query(rx, OUT) == 0 and query(rx, READ) == 9
            assert rx.recv(9) == b"delivered"
            assert query(rx, READ) == 0


def udp(family, ip):
    with socket.socket(family, 2) as tx, socket.socket(family, 2) as rx, tx.dup() as other:
        rx.bind((ip, 0))
        tx.connect(rx.getsockname())
        assert query(tx, OUT) == 0
        query(tx, UNSENT, errno.ENOTTY)
        for chunk in (b"", b"prefix", b"x" * 1024):
            assert tx.send(chunk, socket.MSG_MORE) == len(chunk)
            pending = query(other, OUT)
            assert pending > len(chunk) and query(tx, OUT) == pending
            assert query(rx, READ) == 0
            assert other.send(b"!") == 1
            assert query(tx, OUT) == 0 and query(rx, OUT) == 0
            assert query(rx, READ) == len(chunk) + 1
            assert rx.recv(2048) == chunk + b"!"
        tx.setsockopt(17, 1, 1)
        tx.send(b"test")
        assert query(other, OUT) >= 4
        other.setsockopt(17, 1, 0)
        assert query(tx, OUT) == 0 and rx.recv(16) == b"test"


signal.alarm(8)
for family, ip in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    tcp(family, ip)
    udp(family, ip)
local, pair = socket.socketpair()
with local, pair:
    assert query(local, OUT) == 0
master, slave = os.openpty()
try:
    assert query(master, OUT) == query(slave, OUT) == 0
finally:
    os.close(master)
    os.close(slave)
print("IP queue queries passed")
