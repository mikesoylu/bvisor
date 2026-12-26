"""A committed timer change must not be replayed across a signal."""
import ctypes
import errno
import fcntl
import os
import resource
import signal
import time

lib = ctypes.CDLL(None, use_errno=True)
ticks = 0


def handler(*args):
    global ticks
    ticks += 1


def update(fd, flags, times, old):
    while True:
        result = lib.timerfd_settime(fd, flags, times, old)
        if result == -1 and ctypes.get_errno() == errno.EINTR:
            continue
        assert result == 0, ctypes.get_errno()
        return


def exercise(flags):
    fd = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
    alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 520 else 32)
    array = ctypes.c_long * 4
    deadline = int(time.monotonic()) + 7200 if flags else 7200
    old = array()
    update(fd, flags, array(1, 0, deadline, 0), None)
    signal.setitimer(signal.ITIMER_REAL, .00075, .00075)
    try:
        for i in range(1, 1025):
            spec = array(i+1, 0, deadline, 0)
            update(alias if i & 1 else fd, flags, spec, old)
            assert (old[0], old[1]) == (i, 0), (flags, i, list(old))
            assert 7100 <= old[2] <= 7200, (flags, i, list(old))
    finally:
        while True:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                break
            except InterruptedError:
                pass
    update(fd, 0, array(), old)
    assert old[0] == 1025
    assert os.timerfd_gettime_ns(alias) == (0, 0)
    os.close(alias)
    os.close(fd)


signal.signal(signal.SIGALRM, handler)
signal.siginterrupt(signal.SIGALRM, False)
for mode in (0, os.TFD_TIMER_ABSTIME):
    exercise(mode)
assert ticks
print("timer changes passed")
