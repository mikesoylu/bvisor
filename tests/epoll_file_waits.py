"""Mask-free epoll sleeps, raw signal returns and unconsumed edge events."""
import ctypes as c
import errno
import os
import select
import signal
import struct
import time

lib = c.CDLL(None, use_errno=True)
timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
alias = os.dup(timer)
empty = os.eventfd(0, os.EFD_NONBLOCK)
seen = []
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))
tag = 0xabcddcba01234567


def sleep_on(ep, nr, interrupted):
    output = (c.c_ubyte * 24)(*([0x37] * 24))
    # NULL mask ignores the entire sixth register. A negative int
    # timeout ignores the high word. pwait2 takes a full pointer.
    timeout = None if nr == 441 else c.c_ulong(0x513579ab80000000)
    result = lib.syscall(nr, ep.fileno(), output, 2, timeout, None, c.c_ulong(0x1234567811111111))
    err = c.get_errno()
    if interrupted:
        assert result == -1 and err == errno.EINTR, (nr, result, err)
        assert bytes(output) == b"7" * 24
        return
    events = sorted(struct.iter_unpack("=IQ", output))
    assert result == 2 and events == [(1, tag), (1, tag + 1)], (nr, result, err, events)
    assert int.from_bytes(os.read(timer, 8), "little") == 1


for nr in (232, 281, 441):
    for mode in (0, select.EPOLLET, select.EPOLLONESHOT):
        with select.epoll() as ep:
            for index, fd in enumerate((timer, alias, empty)):
                event = struct.pack("=IQ", mode | select.EPOLLIN, tag + index)
                assert lib.epoll_ctl(ep.fileno(), 1, fd, event) == 0
            for restart in (True, False):
                signal.siginterrupt(signal.SIGALRM, not restart)
                seen.clear()
                os.timerfd_settime_ns(timer, initial=2_000_000_000)
                signal.setitimer(signal.ITIMER_REAL, .06)
                sleep_on(ep, nr, True)
                assert seen == [signal.SIGALRM], seen
                os.timerfd_settime_ns(timer, initial=60_000_000)
                sleep_on(ep, nr, False)
                if mode == select.EPOLLONESHOT:
                    for index, fd in enumerate((timer, alias)):
                        event = struct.pack("=IQ", mode | select.EPOLLIN, tag + index)
                        assert lib.epoll_ctl(ep.fileno(), 3, fd, event) == 0
