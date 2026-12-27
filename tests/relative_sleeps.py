"""Relative sleeps use one elapsed-time deadline across interruptions."""
import ctypes as c
import errno
import mmap
import os
import signal
import sys
import time

lib = c.CDLL(None, use_errno=True)
pair = c.c_long * 2
marker = c.c_ulong(0x1abcdeff55667788)


def sleep(clock, interval, remainder=None):
    if clock is None:
        rc = lib.syscall(35, interval, remainder, 19, 23, 29, marker)
    else:
        rc = lib.syscall(230, clock, 0, interval, remainder, 29, marker)
    return rc if rc >= 0 else -c.get_errno()


# A caller may supply the internal selector in an ignored word.
# It has no corresponding stop and must satisfy the original policy.
for nr, args in [(35, (pair(0, 1_000_000), 0, 0, 0)), (230, (1, 0, pair(0, 1_000_000), 0))]:
    rc = lib.syscall(nr, *args, 0, c.c_ulong(0x52425053))
    if sys.argv[1:] == ["filtered"]:
        assert rc == -1 and c.get_errno() == errno.EACCES, (nr, rc, c.get_errno())
    else:
        assert rc == 0, (nr, c.get_errno())

seen = []


def handler(sig, frame):
    seen.append(sig)
    # A handler's own sleep has no part in the interrupted call.
    assert sleep(1, pair(0, 1_000_000)) == 0


signal.signal(signal.SIGALRM, handler)
for clock in (None, 0, 1, 7):
    for restart in (True, False):
        seen.clear()
        signal.siginterrupt(signal.SIGALRM, not restart)
        duration = pair(2, 0)
        signal.setitimer(signal.ITIMER_REAL, .03)
        try:
            assert sleep(clock, duration) == -errno.EINTR
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert seen == [signal.SIGALRM] and duration[:] == [2, 0]
        rest = pair(71, 72)
        assert sleep(clock, pair(0, 2_000_000), rest) == 0 and rest[:] == [71, 72]
    duration = pair(0, 12_000_000)
    start = time.monotonic()
    assert sleep(clock, duration) == 0
    assert time.monotonic() - start >= .010 and duration[:] == [0, 12_000_000]


# A completed sleep never inspects the output buffer. A signal can
# instead expose an invalid remainder, or write over the request.
for clock in (None, 0, 1, 7):
    bad = c.c_void_p(1)
    assert sleep(clock, pair(0, 1_000_000), bad) == 0
    for output in ("normal", "alias", "fault"):
        duration = pair(2, 0)
        rest = pair(-1, -1) if output == "normal" else duration if output == "alias" else bad
        seen.clear()
        signal.setitimer(signal.ITIMER_REAL, .03)
        try:
            result = sleep(clock, duration, rest)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert result == (-errno.EFAULT if output == "fault" else -errno.EINTR), (clock, output, result)
        assert seen == [signal.SIGALRM]
        if output != "fault":
            assert 0 < rest[0] * 10**9 + rest[1] < 2 * 10**9 and 0 <= rest[1] < 10**9
        if output != "alias":
            assert duration[:] == [2, 0]


# A default-action stop cancels the listener. Mutate the old
# timespec only after the job stop has been acknowledged. Restart
# must use the deadline captured before the process stopped.
for clock in (None, 0, 1, 7):
    with mmap.mmap(-1, 4096) as mem:
        duration = pair.from_buffer(mem)
        duration[:] = 0, 260_000_000
        read, write = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read)
            os.write(write, b"x")
            start = time.monotonic()
            rc = sleep(clock, duration)
            elapsed = time.monotonic() - start
            assert rc == 0 and elapsed >= .240, (clock, rc, elapsed)
            assert sleep(clock, duration) == -errno.EINVAL
            os._exit(0)
        os.close(write)
        assert os.read(read, 1) == b"x"
        os.close(read)
        time.sleep(.07)
        os.kill(child, signal.SIGSTOP)
        pid, status = os.waitpid(child, os.WUNTRACED)
        assert pid == child and os.WIFSTOPPED(status), status
        duration[:] = -1, 0
        time.sleep(.04)
        os.kill(child, signal.SIGCONT)
        del duration
        assert os.waitpid(child, 0) == (child, 0)
print("relative sleeps passed")
