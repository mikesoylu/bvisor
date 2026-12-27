"""Nonblocking pipe and counter outcomes, runnable directly on Linux."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal
import sys
import time


lib = c.CDLL(None, use_errno=True)
data = c.create_string_buffer(b"abcdefgh", 8)
ptr = c.addressof(data)
vectors = (c.c_ulong * 4)(ptr, 3, ptr + 3, 5)
short = (c.c_ulong * 4)(ptr, 3, ptr + 3, 4)
empty = (c.c_ulong * 4)(ptr, 0, ptr, 0)
bad = (c.c_ulong * 4)(ptr, 8, -1, 0)


def check(nr, fd, buf, count, error):
    n = lib.syscall(nr, fd, buf, count)
    assert n == -1 and c.get_errno() == error, (nr, fd, n, c.get_errno(), error)


def alias(fd):
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520 if limit > 520 else 32)


r, w = os.pipe2(os.O_NONBLOCK)
e = os.eventfd(0, os.EFD_NONBLOCK)
t = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
read, write, event, timer = map(alias, (r, w, e, t))
old = b"p" * fcntl.fcntl(w, fcntl.F_GETPIPE_SZ)
assert os.write(w, old) == len(old)
for fd in (e, t):
    check(0, fd, data, 0, errno.EINVAL)
    assert lib.syscall(19, fd, empty, 0) == 0
    check(19, fd, bad, 2, errno.EFAULT)

rounds = int(sys.argv[1])
for i in range(rounds):
    check(1, w, data, 8, errno.EAGAIN)
    check(20, write, vectors, 2, errno.EAGAIN)
assert os.read(read, len(old)) == old
for i in range(rounds):
    check(0, r, data, 8, errno.EAGAIN)
    check(19, read, vectors, 2, errno.EAGAIN)
    for fd, other in ((e, event), (t, timer)):
        check(0, fd, data, 8, errno.EAGAIN)
        check(19, other, vectors, 2, errno.EAGAIN)
        check(0, other, data, 7, errno.EINVAL)
        check(19, fd, short, 2, errno.EINVAL)
        assert lib.syscall(19, other, empty, 2) == 0
assert data.raw == b"abcdefgh"
for fd in (r, w, e, t, read, write, event, timer):
    assert not os.get_blocking(fd)
# A bad final vector must fail before consuming a ready counter.
os.eventfd_write(e, 31)
check(19, event, bad, 2, errno.EFAULT)
assert os.eventfd_read(e) == 31
assert os.write(write, b"end") == 3
os.close(w)
os.close(write)
assert os.read(r, 8) == b"end"
assert os.read(read, 8) == b""
for fd in (r, read, e, t, event, timer):
    os.close(fd)

# POLLOUT can be clear even when a write can merge with the final
# buffer. A reader disappearing from the full pipe changes the error.
r, w = os.pipe2(os.O_NONBLOCK)
capacity = fcntl.fcntl(r, fcntl.F_GETPIPE_SZ)
assert os.write(w, b"x" * (capacity - 3)) == capacity - 3
assert os.write(w, b"abc") == 3
assert os.read(r, capacity) == b"x" * (capacity - 3) + b"abc"
assert os.write(w, b"z" * capacity) == capacity
os.close(r)
seen = []
signal.signal(signal.SIGPIPE, lambda number, frame: seen.append(number))
check(1, w, data, 8, errno.EPIPE)
check(20, w, vectors, 2, errno.EPIPE)
assert seen == [signal.SIGPIPE] * 2
os.close(w)
