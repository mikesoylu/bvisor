"""Private wait vector validation, clock ordering and signal restarts."""
import ctypes as c
import errno
import signal
import threading
import time

lib = c.CDLL(None, use_errno=True)
high = 1 << 32
signal.alarm(8)
words = (c.c_uint * 128)()
entries = (c.c_uint64 * (128 * 3))()
for i in range(len(words)):
    entries[3*i:3*i+3] = (0, c.addressof(words) + i*4, 130)


def wait(n, limit, clock, expected, data=entries):
    result = lib.syscall(449, data, c.c_ulong(n | high), c.c_ulong(high), limit, c.c_ulong(clock | high))
    code = -c.get_errno() if result == -1 else result
    assert code == expected, (n, clock, expected, code)


def deadline(seconds, nanos=0):
    return (c.c_long * 2)(seconds, nanos)


expired = deadline(0, 1)
bad = deadline(1, 10**9)
for n in (1, 2, 8, 128):
    words[0] = 1
    for clock in (0, 1):
        wait(n, expired, clock, -errno.EAGAIN)
        wait(n, bad, clock, -errno.EINVAL, c.c_void_p(1))
        wait(n, deadline(-1), clock, -errno.EINVAL)
        wait(n, c.c_void_p(1), clock, -errno.EFAULT)
        wait(n, c.c_void_p(1), clock, -errno.EINVAL, None)
    wait(n, None, 255, -errno.EAGAIN)
    wait(n, expired, 255, -errno.EINVAL)
    last = 3*n-1
    entries[last] = 130 | high
    wait(n, expired, 1, -errno.EINVAL)
    entries[last] = 130
    words[0] = 0
    wait(n, expired, 1, -errno.ETIMEDOUT)
    if n > 1:
        words[n-1] = 3
        wait(n, expired, 1, -errno.EAGAIN)
        words[n-1] = 0

seen = []
signal.signal(signal.SIGUSR1, lambda sig, frame: seen.append(sig))
for n in (1, 4):
    for restart in (False, True):
        signal.siginterrupt(signal.SIGUSR1, not restart)
        activated = threading.Event()
        woke = []

        def wake():
            activated.wait()
            time.sleep(.08)
            signal.pthread_kill(threading.main_thread().ident, signal.SIGUSR1)
            if restart:
                address = c.c_void_p(c.addressof(words) + 4*(n-1))
                for _ in range(200):
                    time.sleep(.004)
                    if lib.syscall(202, address, 129, 1) == 1:
                        woke.append(True)
                        break

        peer = threading.Thread(target=wake)
        peer.start()
        limit = deadline(int(time.monotonic()) + 4)
        activated.set()
        wait(n, limit, 1, n-1 if restart else -errno.EINTR)
        peer.join()
        assert bool(woke) == restart
assert len(seen) == 4
print("vector checks passed")
