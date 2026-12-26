"""Advisory locks across signals, distinct opens and high aliases."""
import ctypes
import errno
import fcntl
import os
import resource
import signal
import struct

lib = ctypes.CDLL(None, use_errno=True)
layout = "hh4xqqi4x"
take = struct.pack(layout, fcntl.F_WRLCK, 0, 17, 9, 0)
give = struct.pack(layout, fcntl.F_UNLCK, 0, 17, 9, 0)
events = 0


def alarm(*_):
    global events
    events += 1


def interrupted(fn, *args):
    signal.siginterrupt(signal.SIGALRM, True)
    signal.setitimer(signal.ITIMER_REAL, .03, .03)
    try:
        assert fn(*args) == -1 and ctypes.get_errno() == errno.EINTR, ctypes.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.siginterrupt(signal.SIGALRM, False)


def exercise(fd, other):
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520 if limit > 520 else 32)
    fcntl.flock(alias, fcntl.LOCK_EX)
    interrupted(lib.flock, other, fcntl.LOCK_SH)
    assert lib.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB) == -1 and ctypes.get_errno() == errno.EAGAIN
    fcntl.flock(fd, fcntl.LOCK_UN)
    fcntl.fcntl(alias, fcntl.F_OFD_SETLKW, take)
    interrupted(lib.fcntl, other, fcntl.F_OFD_SETLKW, take)
    assert lib.fcntl(other, fcntl.F_OFD_SETLK, take) == -1 and ctypes.get_errno() == errno.EAGAIN
    fcntl.fcntl(fd, fcntl.F_OFD_SETLK, give)
    before = events
    signal.setitimer(signal.ITIMER_REAL, .0005, .0005)
    try:
        for i in range(128):
            first, second = (fd, alias) if i & 1 else (alias, fd)
            fcntl.flock(first, fcntl.LOCK_EX)
            fcntl.flock(second, fcntl.LOCK_UN)
            fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(other, fcntl.LOCK_UN)
            fcntl.fcntl(second, fcntl.F_OFD_SETLKW, take)
            fcntl.fcntl(first, fcntl.F_OFD_SETLK, give)
            fcntl.fcntl(other, fcntl.F_OFD_SETLK, take)
            fcntl.fcntl(other, fcntl.F_OFD_SETLKW, give)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    assert events > before
    os.close(alias)
    os.close(fd)
    os.close(other)


signal.signal(signal.SIGALRM, alarm)
fd = os.open("/tmp/private-lock", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
exercise(fd, os.open("/tmp/private-lock", os.O_RDWR))
fd = os.memfd_create("advisory-lock")
exercise(fd, os.open(f"/proc/self/fd/{fd}", os.O_RDWR))
print("advisory locks passed")
