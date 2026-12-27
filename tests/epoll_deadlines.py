"""Finite epoll waits on a private table, Linux amd64."""
import ctypes as c
import errno
import os
import select
import signal
import time

lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))
timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
alias = os.dup(timer)
ready = os.eventfd(1, os.EFD_NONBLOCK)
guard = c.c_ulong(0x1234567812345678)


def wait(ep, nr, ms, expected):
    data = (c.c_uint * 6)(*([0xedededed] * 6))
    stamp = (c.c_long * 2)(ms // 1000, (ms % 1000) * 1_000_000)
    before = bytes(stamp)
    timeout = stamp if nr == 441 else c.c_ulong(0x1234567800000000 | ms)
    start = time.monotonic()
    n = lib.syscall(nr, ep.fileno(), data, 2, timeout, None, guard)
    err = c.get_errno()
    assert n == expected, (nr, n, expected, err, list(data))
    assert bytes(stamp) == before
    if not n:
        assert time.monotonic() - start >= ms / 1000 * .9
    if n == -1:
        assert err == errno.EINTR
    if n == 2:
        assert data[0] == data[3] == 1 and {data[1], data[4]} == {timer, alias}
        assert int.from_bytes(os.read(timer, 8), "little") == 1
    elif n == 1:
        assert data[0] == 1 and data[1] == ready
    else:
        assert bytes(data) == b"\xed" * 24


with select.epoll() as ep:
    ep.register(timer, select.EPOLLIN)
    ep.register(alias, select.EPOLLIN)
    for nr in (232, 281, 441):
        wait(ep, nr, 24, 0)
        for restart in (True, False):
            seen.clear()
            signal.siginterrupt(signal.SIGALRM, not restart)
            signal.setitimer(signal.ITIMER_REAL, .065)
            try:
                wait(ep, nr, 2000, -1)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            assert seen == [signal.SIGALRM], seen
        os.timerfd_settime_ns(timer, initial=60_000_000)
        wait(ep, nr, 2000, 2)

    ep.register(ready, select.EPOLLIN)
    assert ep.poll(0) == [(ready, 1)]
    for nr in (232, 281, 441):
        for _ in range(4):
            wait(ep, nr, 200, 1)

    # Timeout validation precedes ready event copyout even on a cache hit.
    data = (c.c_uint * 3)(33, 34, 35)
    for timeout, error in ((c.c_void_p(1), errno.EFAULT), ((c.c_long * 2)(-1, 0), errno.EINVAL),
                           ((c.c_long * 2)(0, 1_000_000_000), errno.EINVAL)):
        n = lib.syscall(441, ep.fileno(), data, 1, timeout, None, guard)
        assert n == -1 and c.get_errno() == error and list(data) == [33, 34, 35]
    # A real mask and invalid sigsetsize must reach the original syscall.
    mask = c.c_ulong(0)
    for nr in (281, 441):
        timeout = (c.c_long * 2)(1, 0) if nr == 441 else 1000
        assert lib.syscall(nr, ep.fileno(), data, 1, timeout, c.byref(mask), 7) == -1
        assert c.get_errno() == errno.EINVAL
    assert os.eventfd_read(ready) == 1

for mode in (select.EPOLLET, select.EPOLLONESHOT):
    with select.epoll() as ep:
        ep.register(ready, select.EPOLLIN | mode)
        os.eventfd_write(ready, 1)
        wait(ep, 232, 250, 1)
        wait(ep, 441, 10, 0)
        assert os.eventfd_read(ready) == 1
print("Timed epoll waits passed")
