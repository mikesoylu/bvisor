"""Exercise POSIX queue ordering, alias flags and history eviction on Linux and bVisor."""
import ctypes as c
import errno
import os
import socket
import struct
import sys


lib = c.CDLL(None, use_errno=True)
attr = c.c_long * 8
notices = "--no-notices" not in sys.argv
name = f"/queue-data-{os.getpid()}".encode()


def create(size=64, depth=4, access=os.O_RDWR):
    fd = lib.mq_open(name, os.O_CREAT | os.O_EXCL | access, 0o600, attr(0, depth, size))
    assert fd >= 0, c.get_errno()
    return fd


def send(fd, data, priority):
    assert lib.mq_send(fd, data, len(data), priority) == 0, c.get_errno()


def receive(fd, expected, priority, size=64):
    buf = c.create_string_buffer(size)
    rank = c.c_uint()
    count = lib.mq_receive(fd, buf, size, c.byref(rank))
    assert count == len(expected) and rank.value == priority and buf[:count] == expected, (count, rank.value)


def arm(fd):
    if notices:
        assert lib.syscall(244, fd, struct.pack("=Qii48x", 0, 0, 1)) == 0, c.get_errno()


def check(fd, flags, count, total, size=64, depth=4):
    state = attr()
    assert lib.mq_getattr(fd, state) == 0
    assert state[:4] == [flags, depth, size, count], list(state)
    expected = b"QSIZE:%-10d NOTIFY:%-5d SIGNO:0     NOTIFY_PID:%-6d\n" % (
        total, int(notices), os.getpid() if notices else 0)
    assert os.pread(fd, 80, 0) == expected


meta = create(access=os.O_ACCMODE)
try:
    fd = lib.mq_open(name, os.O_RDWR)
    reader = lib.mq_open(name, os.O_RDONLY)
    assert reader >= 0 and fd >= 0
finally:
    assert lib.mq_unlink(name) == 0
alias = os.dup(fd)
for data, priority in ((b"low", 2), (b"first", 32767), (b"", 32767), (b"next", 2)):
    send(alias, data, priority)
arm(reader)
assert lib.mq_setattr(alias, attr(os.O_NONBLOCK), None) == 0
check(fd, os.O_NONBLOCK, 4, 12)
check(reader, 0, 4, 12)
try:
    os.pread(meta, 80, 0)
except OSError as err:
    assert err.errno == errno.EBADF
else:
    raise AssertionError("unexpected metadata-only read")
receive(reader, b"first", 32767)
check(alias, os.O_NONBLOCK, 3, 7)
receive(fd, b"", 32767)
check(reader, 0, 2, 7)
receive(alias, b"low", 2)
receive(reader, b"next", 2)
check(fd, os.O_NONBLOCK, 0, 0)
# The queue stays pinned after becoming empty. Query through a
# metadata-only description and change the per-open flags on another.
state = attr()
assert lib.mq_getattr(meta, state) == 0 and state[:4] == [0, 4, 64, 0]
assert lib.mq_setattr(fd, attr(), state) == 0
assert state[:4] == [os.O_NONBLOCK, 4, 64, 0]
check(alias, 0, 0, 0)
send(fd, b"refill", 2)
assert lib.mq_getattr(alias, state) == 0 and state[:4] == [0, 4, 64, 1]
receive(reader, b"refill", 2)
for old in (reader, meta, alias, fd):
    os.close(old)

# A queue passed by SCM_RIGHTS cannot rely on a private history.
fd = create()
assert lib.mq_unlink(name) == 0
send(fd, b"visible", 4)
arm(fd)
check(fd, 0, 1, 7)
left, right = socket.socketpair()
with left, right:
    assert socket.send_fds(left, [b"x"], [fd]) == 1
    data, fds, _, _ = socket.recv_fds(right, 1, 1)
    assert data == b"x" and len(fds) == 1
    send(fds[0], b"second", 5)
    assert lib.mq_getattr(fd, state) == 0 and state[:4] == [0, 4, 64, 2]
    receive(fd, b"second", 5)
    receive(fds[0], b"visible", 4)
    os.close(fds[0])
os.close(fd)

# Two queues occupy exactly 128 KiB. Adding the third retires one
# complete history. All three must deliver their original messages.
queues = []
for i in range(3):
    fd = create(8192, 8)
    assert lib.mq_unlink(name) == 0
    queues.append(fd)
    for j in range(8):
        send(fd, bytes([i, j]) * 4096, j)
    arm(fd)
for i, fd in enumerate(queues):
    check(fd, 0, 8, 65536, 8192, 8)
    for j in reversed(range(8)):
        receive(fd, bytes([i, j]) * 4096, j, 8192)
    check(fd, 0, 0, 0, 8192, 8)
    os.close(fd)
print("POSIX data passed")
