"""Timed waits with no descriptors. Also runs directly on Linux."""
import ctypes as c
import errno
import mmap
import signal
import time

lib = c.CDLL(None, use_errno=True)
sentinel = c.c_void_p(-1)
empty = (c.c_ulong * 2)(0, 8)
seen = []
signal.signal(signal.SIGALRM, lambda sig, *_: seen.append(sig))
memory = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
times = (c.c_long * 2).from_buffer(memory)
address = c.c_void_p(c.addressof(times))


def run(nr, timeout, last=None):
    count = c.c_ulong(0x455500000000)
    if nr == 271:
        return lib.syscall(nr, c.c_void_p(1), count, timeout, None, 8, 0)
    return lib.syscall(nr, count, sentinel, sentinel, sentinel, timeout, last)


for nr, arg in ((23, None), (270, None), (270, empty), (271, None)):
    unit = 10**6 if nr == 23 else 10**9
    assert run(nr, sentinel, arg) == -1 and c.get_errno() == errno.EFAULT
    times[:] = -1, 0
    assert run(nr, address, arg) == -1 and c.get_errno() == errno.EINVAL
    times[:] = 0, 0
    assert run(nr, address, arg) == 0 and list(times) == [0, 0]
    for readonly in (False, True):
        for restart in (True, False, None):
            initial = unit // 50 if restart is None else 2 * unit
            times[:] = divmod(initial, unit)
            if readonly:
                assert lib.mprotect(address, 4096, mmap.PROT_READ) == 0
            seen.clear()
            if restart is not None:
                signal.siginterrupt(signal.SIGALRM, not restart)
                signal.setitimer(signal.ITIMER_REAL, .03)
            start = time.monotonic()
            rc = run(nr, address, arg)
            err = c.get_errno()
            elapsed = time.monotonic() - start
            signal.setitimer(signal.ITIMER_REAL, 0)
            left = times[0] * unit + times[1]
            if restart is None:
                assert rc == 0 and elapsed >= .018 and not seen, (nr, rc, err, elapsed)
            else:
                assert rc == -1 and err == errno.EINTR and seen == [signal.SIGALRM], (nr, rc, err, seen, elapsed)
            if readonly:
                assert left == initial, (nr, list(times))
                assert lib.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            elif restart is None:
                assert left == 0, (nr, left)
            else:
                assert 0 < left < initial and 0 <= times[1] < unit, (nr, left)
assert list(empty) == [0, 8]
times[:] = 0, 0
assert lib.syscall(271, sentinel, 0, address, None, 8, 0) == -1 and c.get_errno() == errno.EFAULT
print("empty waits passed")
