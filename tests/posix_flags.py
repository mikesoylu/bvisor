"""POSIX queue flag exchange is per description and precedes copyout."""

import ctypes as c
import errno
import fcntl
import os
import signal
import sys
import threading


lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
nonblock = os.O_NONBLOCK
name = b"/bvisor-queue-flags"
fd = lib.mq_open(name, os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600, Attr(0, 2, 32))
assert fd >= 0, c.get_errno()
other = lib.mq_open(name, os.O_RDONLY)
assert other >= 0 and lib.mq_unlink(name) == 0
alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64)
assert lib.mq_send(fd, b"x", 1, 3) == 0


def read_flags(slot):
    result = Attr()
    assert lib.mq_getattr(slot, result) == 0, c.get_errno()
    assert result[1:4] == [2, 32, 1]
    return result[0]


def exchange(slot, desired, expected):
    # A single user buffer serves as both input and output. Linux
    # samples the new flags before replacing the entire structure.
    value = Attr(desired, -1, -1, -1)
    assert lib.syscall(245, slot, value, value) == 0, c.get_errno()
    assert value[:4] == [expected, 2, 32, 1], (desired, expected, value[:4])


def failure(code, slot, new, old):
    assert lib.syscall(245, slot, new, old) == -1
    assert c.get_errno() == code, (code, c.get_errno())


bad = c.c_void_p(1)
failure(errno.EFAULT, -1, bad, None)
failure(errno.EINVAL, -1, Attr(1), None)
failure(errno.EBADF, -1, Attr(), None)
failure(errno.EFAULT, alias, Attr(nonblock), bad)
assert read_flags(fd) == nonblock and read_flags(other) == 0
failure(errno.EFAULT, alias, bad, Attr())
failure(errno.EINVAL, alias, Attr(1 << 32), Attr())
exchange(fd, 0, nonblock)

# A forked child and then a worker thread share this open description.
pid = os.fork()
if pid == 0:
    exchange(fd, nonblock, 0)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
exchange(alias, 0, nonblock)

def worker():
    exchange(alias, nonblock, 0)
    assert read_flags(fd) == nonblock
    exchange(fd, 0, nonblock)
    checked.append(True)


checked = []
thread = threading.Thread(target=worker)
thread.start()
thread.join()
assert checked == [True] and read_flags(fd) == 0

# Replaying a completed exchange on a signal would report the new flags
# as the old ones. Do not ask an interruptible listener to guarantee that.
repeats = int(sys.argv[1])
interrupt = int(sys.argv[2])
signal.signal(signal.SIGALRM, lambda *unused: None)
signal.siginterrupt(signal.SIGALRM, False)
if interrupt:
    signal.setitimer(signal.ITIMER_REAL, 0.001, 0.001)
try:
    for _ in range(repeats):
        exchange(alias, nonblock, 0)
        exchange(fd, 0, nonblock)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
assert read_flags(alias) == 0 and read_flags(other) == 0
os.dup2(other, alias)
exchange(alias, nonblock, 0)
assert read_flags(other) == nonblock and read_flags(fd) == 0
for slot in (alias, other, fd):
    os.close(slot)
