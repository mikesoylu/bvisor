"""One-word waits, raw error ordering, signal restarts and scalar wakeups."""

import ctypes as c
import errno
import os
import signal
import threading
import time


lib = c.CDLL(None, use_errno=True)
word = c.c_uint(42)
address = c.addressof(word)
entry = (c.c_uint64 * 3)(0, address, 130)
base = c.addressof(entry)
high = 1 << 32


def wait(expected, ptr=base, count=1, flags=0, timeout=0, clock=-1):
    value = lib.syscall(449, c.c_void_p(ptr), c.c_ulong(count), c.c_ulong(flags),
                        c.c_void_p(timeout), c.c_ulong(clock), c.c_ulong(0x987654321))
    result = value if value >= 0 else -c.get_errno()
    assert result == expected, (result, expected, tuple(entry), count, flags, clock)


for mode in [2, 130]:
    entry[2] = mode
    for _ in range(8):
        wait(-errno.EAGAIN, count=high | 1, flags=high)
    wait(-errno.EINVAL, ptr=0)
    wait(-errno.EFAULT, ptr=1)
    entry[0] = high
    wait(-errno.EINVAL)
    entry[0] = 0
    entry[1] = address + 1
    wait(-errno.EINVAL)
    entry[1] = address
    entry[2] = high | mode
    wait(-errno.EINVAL)
    entry[2] = mode
    wait(-errno.EINVAL, count=0)
    wait(-errno.EINVAL, flags=1)
    wait(-errno.EFAULT, timeout=1, clock=1)
    entry[0] = word.value
    expired = (c.c_long * 2)(0, 1)
    wait(-errno.ETIMEDOUT, timeout=c.addressof(expired), clock=1)
    entry[0] = 0

# The caller's original syscall must be restored for both EINTR
# and SA_RESTART. A normal scalar wake must wake the vector waiter.
seen = []
signal.signal(signal.SIGUSR1, lambda sig, frame: seen.append(sig))
for private in (0, 128):
    for restart in (False, True):
        signal.siginterrupt(signal.SIGUSR1, not restart)
        entry[:] = word.value, address, private | 2
        ready = threading.Event()
        woke = []

        def wake():
            ready.wait()
            time.sleep(.06)
            signal.pthread_kill(threading.main_thread().ident, signal.SIGUSR1)
            if restart:
                time.sleep(.06)
                until = time.monotonic() + 4
                while time.monotonic() < until:
                    if lib.syscall(202, c.byref(word), private | 1, 1, 0, 0, 0) == 1:
                        woke.append(True)
                        return
                    time.sleep(.005)
                os._exit(93)

        worker = threading.Thread(target=wake)
        worker.start()
        ready.set()
        signal.alarm(6)
        try:
            wait(0 if restart else -errno.EINTR, count=high | 1, flags=high)
            worker.join()
        finally:
            signal.alarm(0)
        assert seen == [signal.SIGUSR1] and bool(woke) == restart, (seen, woke)
        seen.clear()
        assert tuple(entry) == (word.value, address, private | 2)

print("single-word waits passed")
