"""Sleep deadlines, interruption, remaining time and error precedence."""
import ctypes as c
import errno
import signal
import sys
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
pair = c.c_long * 2


def check(wanted, *args):
    rc = lib.syscall(*args)
    actual = c.get_errno() if rc == -1 else rc
    assert actual == wanted, (args, actual, wanted)


if "filtered" in sys.argv:
    check(errno.EACCES, 35, pair(), 0)
    check(errno.EACCES, 230, 1, 1, pair(), 0)
    sys.exit()

check(errno.EFAULT, 35, 1, 0)
check(0, 35, pair(), 1)
for bad in (pair(-1, 0), pair(0, -1), pair(0, 10**9)):
    check(errno.EINVAL, 35, bad, 0)
    check(errno.EINVAL, 230, 1, 1, bad, 0)
for clock in (3, 4, 5, 6):
    check(errno.EOPNOTSUPP, 230, clock, 0, 1, 0)
for clock in (10, 12, 0x7fffffff):
    check(errno.EINVAL, 230, clock, 0, 1, 0)
for clock in (0, 1, 7, 11):
    check(errno.EFAULT, 230, clock, 0, 1, 0)
    check(0, 230, c.c_ulong(2**32 | clock), 2, pair(), 1)
    before = time.clock_gettime_ns(clock)
    check(0, 230, clock, 3, pair(*divmod(before-1, 10**9)), 1)
    deadline = before + 2_000_000
    check(0, 230, clock, 1, pair(*divmod(deadline, 10**9)), 1)
    assert time.clock_gettime_ns(clock) >= deadline

# Use raw calls so Python does not automatically restart the sleep.
delivered = []
signal.signal(signal.SIGALRM, lambda signum, frame: delivered.append(signum))
for number, clock, flags in ((35, 1, 0), (230, 1, 0), (230, 7, 1)):
    old = pair(-1, -1)
    start = time.clock_gettime_ns(clock) if flags else 0
    req = pair(*divmod(start + 2_000_000_000, 10**9))
    args = (35, req, old) if number == 35 else (230, clock, flags, req, old)
    signal.setitimer(signal.ITIMER_REAL, .06, .06)
    try:
        check(errno.EINTR, *args)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if flags:
        assert old[:] == [-1, -1]
    else:
        assert 0 <= old[0] < 2 and 0 <= old[1] < 10**9, old[:]
    assert delivered.pop() == signal.SIGALRM
print("sleeps passed")
