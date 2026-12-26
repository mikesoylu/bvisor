"""Each successful F_SEAL_SEAL is final, including across signals."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal
import struct
import termios
import time


def set_blocking(fd, value):
    fcntl.ioctl(fd, termios.FIONBIO, struct.pack("i", not value))


def duplicate(fd):
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520 if limit > 520 else 32)


def counter_flags(fd):
    assert fd >= 0, c.get_errno()
    alias = duplicate(fd)
    previous = fcntl.fcntl(fd, fcntl.F_GETFL)
    for i in range(12):
        set_blocking(alias, False)
        assert not os.get_blocking(fd)
        fcntl.fcntl(fd, fcntl.F_SETFL, previous)
        assert os.get_blocking(alias)
    os.close(fd)
    os.close(alias)


count = 0


def handler(*args):
    global count
    count += 1


counter_flags(os.eventfd(0, 0))
counter_flags(os.timerfd_create(time.CLOCK_MONOTONIC, flags=0))
lib = c.CDLL(None, use_errno=True)
counter_flags(lib.signalfd(-1, c.byref((c.c_ulong * 16)()), 0))
counter_flags(lib.inotify_init1(0))
counter_flags(lib.epoll_create1(0))
signal.signal(signal.SIGALRM, handler)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, .0005, .0005)
try:
    for i in range(384):
        fd = os.memfd_create("once", os.MFD_ALLOW_SEALING)
        alias = duplicate(fd)
        target = alias if i & 1 else fd
        assert fcntl.fcntl(target, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL) == 0
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & fcntl.F_SEAL_SEAL
        try:
            fcntl.fcntl(alias, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK)
        except OSError as e:
            assert e.errno == errno.EPERM, e
        else:
            raise AssertionError("seal was lost")
        os.close(fd)
        os.close(alias)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
assert count
print("file controls passed")
