"""Readiness objects must retain their semantics when installed across a listener."""
import ctypes as c
import errno
import fcntl
import os
import select
import struct
import time

syscall = c.CDLL(None, use_errno=True).syscall
Times = c.c_long * 4


def refused(code, *args):
    assert syscall(*args) == -1 and c.get_errno() == code, (args, c.get_errno())


def flags(fd, expected):
    assert fd >= 0, c.get_errno()
    assert os.get_inheritable(fd) == (not bool(expected & os.O_CLOEXEC))
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK == expected & os.O_NONBLOCK


for nr, args in ((213, (0,)), (213, (-1,)), (291, (1,)), (294, (1,)),
                 (283, (2, 0)), (283, (1, 1)), (290, (0, 2))):
    refused(errno.EINVAL, nr, *args)
for nr, args in ((213, (1,)), (253, ()), (284, (11,))):
    fd = syscall(nr, *args)
    flags(fd, 0)
    if nr == 284:
        assert os.eventfd_read(fd) == 11
    os.close(fd)
both = os.O_CLOEXEC | os.O_NONBLOCK
notify = syscall(294, both)
flags(notify, both)
wd = syscall(254, notify, b"/tmp", 0x100)
assert wd >= 0, c.get_errno()
epfd = syscall(291, os.O_CLOEXEC)
flags(epfd, os.O_CLOEXEC)
events = select.epoll.fromfd(epfd)
counter = syscall(290, 2, both | os.EFD_SEMAPHORE)
flags(counter, both)
timer = syscall(283, time.CLOCK_MONOTONIC, both)
flags(timer, both)
for fd in (timer, notify, counter):
    events.register(fd, select.EPOLLIN)
assert events.poll(0) == [(counter, select.EPOLLIN)]
assert os.eventfd_read(counter) == os.eventfd_read(counter) == 1
assert not events.poll(0)
with open("/tmp/notify", "wb"):
    pass
assert events.poll(1) == [(notify, select.EPOLLIN)]
assert struct.unpack_from("i", os.read(notify, 4096))[0] == wd
assert syscall(255, notify, wd) == 0
events.unregister(notify)
os.close(notify)
prev = Times()
refused(errno.EBADF, 287, -1, prev)
refused(errno.EINVAL, 287, counter, prev)
refused(errno.EFAULT, 287, timer, None)
refused(errno.EFAULT, 286, timer, 0, None, None)
refused(errno.EINVAL, 286, timer, 0, Times(0, 0, 0, 1_000_000_000), None)
refused(errno.EINVAL, 286, timer, 4, Times(), None)
assert syscall(286, timer, 0, Times(0, 100_000, 10, 0), prev) == 0
assert not any(prev)
alias = os.dup(timer)
assert syscall(287, alias, prev) == 0 and tuple(prev[:2]) == (0, 100_000)
assert 0 < prev[2] <= 10
deadline = time.monotonic_ns() + 10_000_000
assert syscall(286, alias, 1, Times(0, 0, *divmod(deadline, 1_000_000_000)), prev) == 0
assert tuple(prev[:2]) == (0, 100_000) and prev[2] > 0
assert events.poll(2) == [(timer, select.EPOLLIN)]
assert time.monotonic_ns() >= deadline
assert int.from_bytes(os.read(alias, 8), "little") == 1 and not events.poll(0)
assert syscall(286, timer, 1, Times(), None) == 0
assert syscall(287, alias, prev) == 0 and not any(prev)
events.close()
for fd in (timer, alias, counter):
    os.close(fd)
print("readiness passed")
