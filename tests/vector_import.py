"""Reject malformed iovecs before changing file or socket state."""
import ctypes as c
import errno
import os
import select
import socket


lib = c.CDLL(None, use_errno=True)
buf = c.create_string_buffer(b"abcd", 4)
addr = c.addressof(buf)
vector = (c.c_ulong * 4)(addr, 4, 0, 0)
message = (c.c_ulong * 8)(0, 0, c.addressof(vector), 2)


def rejected(nr, fd):
    for base, size, code in ((-1, 0, errno.EFAULT), (-1, 1, errno.EFAULT),
                             (0, -1, errno.EINVAL), (2**56 - 1, 16, errno.EFAULT)):
        vector[2], vector[3] = base, size
        message[7] = 0xfeed
        if nr in (19, 20):
            rc = lib.syscall(nr, fd, vector, 2)
        elif nr in (47, 46):
            rc = lib.syscall(nr, fd, message, socket.MSG_DONTWAIT)
        else:
            rc = lib.syscall(nr, fd, message, 1, socket.MSG_DONTWAIT, None)
        assert rc == -1 and c.get_errno() == code, (nr, fd, base, size, rc, c.get_errno())
        assert message[7] == 0xfeed and buf.raw == b"abcd"
    vector[2] = vector[3] = 0


fd = os.memfd_create("offset")
assert os.write(fd, b"kept") == 4
assert os.lseek(fd, 0, 0) == 0
for nr in (19, 20):
    rejected(nr, fd)
    assert os.lseek(fd, 0, 1) == 0 and os.pread(fd, 4, 0) == b"kept"
assert lib.syscall(19, fd, vector, 2) == 4 and buf.raw == b"kept"
os.close(fd)
buf.raw = b"abcd"
r, w = os.pipe2(os.O_NONBLOCK)
rejected(20, w)
assert os.write(w, b"kept") == 4
rejected(19, r)
assert os.read(r, 8) == b"kept"
os.close(w)
os.close(r)


def exchange(sender, receiver):
    with sender, receiver:
        for nr in (20, 46, 307):
            rejected(nr, sender.fileno())
        assert sender.send(b"kept") == 4
        assert select.select([receiver], [], [], 2)[0]
        for nr in (19, 47, 299):
            rejected(nr, receiver.fileno())
        assert lib.syscall(47, receiver.fileno(), message, socket.MSG_DONTWAIT) == 4
        assert buf.raw == b"kept"
        assert not select.select([receiver], [], [], 0)[0]
        buf.raw = b"abcd"


for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    exchange(*socket.socketpair(type=kind))
    server = socket.socket(socket.AF_INET, kind)
    server.bind(("127.0.0.1", 0))
    if kind == socket.SOCK_STREAM:
        server.listen()
    client = socket.socket(socket.AF_INET, kind)
    client.connect(server.getsockname())
    if kind == socket.SOCK_STREAM:
        peer, _ = server.accept()
        server.close()
    else:
        peer = server
    exchange(client, peer)
