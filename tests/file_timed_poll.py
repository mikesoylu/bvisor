"""Ready file polls with and without virtual IP state, including pending rights."""
import array
import ctypes as c
import errno
import os
import resource
import select
import socket
import struct
import sys
import time

libc = c.CDLL(None, use_errno=True)
IN, OUT = select.POLLIN, select.POLLOUT
rights = array.array("i")
endpoint = socket.socket(type=socket.SOCK_DGRAM) if "--udp" in sys.argv else None
file = os.memfd_create("ready")
os.write(file, b"content")
empty = os.eventfd(0, os.EFD_NONBLOCK)


def check(nr, entries, ms=None):
    before = [fd & 0xffffffff | mask << 32 for fd, mask, _ in entries]
    rows = (c.c_uint64 * len(entries))(*(row | 0xbeef << 48 for row in before))
    duration = (c.c_long * 2)(*divmod((ms or 0) * 1_000_000, 1_000_000_000))
    timeout = -1 if ms is None else ms
    if nr == 271:
        timeout = None if ms is None else duration
    rc = libc.syscall(nr, rows, len(entries), timeout, c.c_void_p(), c.c_size_t(8))
    assert rc == sum(expected != 0 for _, _, expected in entries), (nr, rc, c.get_errno())
    assert [v & 0xffffffffffff for v in rows] == before, list(rows)
    assert [v >> 48 for v in rows] == [v for _, _, v in entries], (nr, entries, list(rows))
    if nr == 271 and ms is not None:
        sec, ns = duration
        assert 0 <= ns < 1_000_000_000
        left = sec * 1_000_000_000 + ns
        if rc and ms:
            assert 0 < left < ms * 1_000_000, (ms, left)
        else:
            assert left == 0, (ms, left)


for nr in (7, 271):
    for ms in (None, 3000):
        check(nr, [(file, IN | OUT, IN | OUT)], ms)
        check(nr, [(file, IN, IN), (-1, 0xffff, 0), (empty, IN, 0)], ms)
    start = time.monotonic()
    check(nr, [(empty, IN, 0)], 12)
    assert time.monotonic() - start >= .010

for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
    tx, rx = socket.socketpair(type=kind)
    alias = os.dup(rx.fileno())
    try:
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        assert tx.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [file]))]) == 1
        for nr in (7, 271):
            for ms in (None, 3000):
                check(nr, [(rx.fileno(), IN, IN), (alias, IN, IN), (empty, IN, 0)], ms)
                check(nr, [(alias, IN, IN)], ms)
        check(271, [(rx.fileno(), IN, IN), (alias, IN, IN)], 0)
        check(271, [(alias, IN, IN)], 0)
        data, extra, flags, _ = rx.recvmsg(1, 128, socket.MSG_DONTWAIT)
        assert data == b"x" and not (flags & socket.MSG_CTRUNC)
        controls = {(level, key): value for level, key, value in extra}
        pid, uid, gid = struct.unpack("iII", controls[socket.SOL_SOCKET, socket.SCM_CREDENTIALS])
        assert uid == os.getuid() and gid == os.getgid()
        rights.frombytes(controls[socket.SOL_SOCKET, socket.SCM_RIGHTS])
        assert len(rights) == 1
        other = rights.pop()
        assert os.pread(other, 7, 0) == b"content"
        assert os.lseek(other, 0, os.SEEK_CUR) == os.lseek(file, 0, os.SEEK_CUR) == 7
        os.close(other)
        os.dup2(empty, alias)
        check(271, [(rx.fileno(), IN, 0), (alias, IN, 0), (file, IN, IN)], 3000)
    finally:
        os.close(alias)
        tx.close()
        rx.close()

# Invalid time precedes nfds. No output fields may be changed on either error.
rows = (c.c_uint64 * 5)(*[file | IN << 32 | 0x55 << 48] * 5)
before = bytes(rows)
resource.setrlimit(resource.RLIMIT_NOFILE, (4, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
for timeout, code in ((1, errno.EFAULT), ((c.c_long * 2)(1, 0), errno.EINVAL), (None, errno.EINVAL)):
    assert libc.syscall(271, rows, len(rows), timeout, c.c_void_p(), c.c_size_t(8)) == -1
    assert c.get_errno() == code and bytes(rows) == before
assert libc.syscall(7, rows, len(rows), -1) == -1 and c.get_errno() == errno.EINVAL
assert bytes(rows) == before
if endpoint is not None:
    endpoint.close()
os.close(empty)
os.close(file)
print("timed file polls passed")
