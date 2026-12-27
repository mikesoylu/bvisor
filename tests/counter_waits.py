"""Blocked timerfd and eventfd reads through low and high aliases."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal
import time


lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))
slot = 520 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024 else 31
guard = b"." * 16
buf = c.create_string_buffer(guard, 16)
vec = (c.c_ulong * 6)(c.addressof(buf) + 11, 3, 0, 0, c.addressof(buf), 10)


def read(fd, scatter):
    buf.raw = guard
    if scatter:
        n = lib.readv(fd, vec, 3)
    else:
        n = lib.read(fd, buf, len(buf))
    error = c.get_errno()
    raw = buf.raw
    if n < 0:
        assert raw == guard and error == errno.EINTR, (n, error, raw)
        return None
    assert n == 8, (fd, n, error)
    if scatter:
        assert raw[5:11] == guard[5:11] and raw[14:] == guard[14:], raw
        raw = raw[11:14] + raw[:5]
    else:
        assert raw[8:] == guard[8:], raw
        raw = raw[:8]
    return int.from_bytes(raw, "little")


for mode in ("timer", "event", "semaphore"):
    timer = mode == "timer"
    sem = mode == "semaphore"
    original = os.timerfd_create(time.CLOCK_MONOTONIC) if timer else os.eventfd(0, os.EFD_SEMAPHORE if sem else 0)
    alias = fcntl.fcntl(original, fcntl.F_DUPFD_CLOEXEC, slot)
    for fd, scatter in ((original, False), (alias, True)):
        signal.siginterrupt(signal.SIGALRM, True)
        seen.clear()
        signal.setitimer(signal.ITIMER_REAL, .04)
        assert read(fd, scatter) is None
        assert seen == [signal.SIGALRM], seen
        assert os.get_blocking(original) and os.get_blocking(alias)
        if timer:
            os.timerfd_settime_ns(original, initial=120_000_000)
        else:
            child = os.fork()
            if not child:
                time.sleep(.12)
                assert os.get_blocking(original)
                os.eventfd_write(original, 3)
                os._exit(0)
        seen.clear()
        signal.siginterrupt(signal.SIGALRM, False)
        signal.setitimer(signal.ITIMER_REAL, .04)
        assert read(fd, scatter) == (1 if timer or sem else 3)
        assert seen == [signal.SIGALRM], seen
        if not timer:
            assert os.waitpid(child, 0) == (child, 0)
        if sem:
            assert os.eventfd_read(alias) == os.eventfd_read(original) == 1
        os.set_blocking(alias, False)
        try:
            os.read(original, 8)
        except BlockingIOError as e:
            assert e.errno == errno.EAGAIN
        else:
            raise AssertionError("counter replayed after a completed read")
        os.set_blocking(original, True)
    os.close(alias)
    os.close(original)
print("counter waits passed")
