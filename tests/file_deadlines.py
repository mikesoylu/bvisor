"""Linux select, pselect6 and ppoll expose the time left even when a handler interrupts them."""
import ctypes as c
import errno
import mmap
import os
import signal
import time

lib = c.CDLL(None, use_errno=True)
timer = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
idle = os.eventfd(0, os.EFD_NONBLOCK)
seen = []
signal.signal(signal.SIGALRM, lambda number, frame: seen.append(number))
guard = c.c_ulong(0xcafebabeaa55cc33)
storage = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
limit = (c.c_long * 2).from_buffer(storage)
address = c.c_void_p(c.addressof(limit))


def wait(nr, action, readonly=False, pair=None):
    scale = 1_000_000 if nr == 23 else 1_000_000_000
    initial = scale // 25 if action == "expire" else 2 * scale
    limit[:] = divmod(initial, scale)
    if readonly:
        assert lib.mprotect(address, 4096, mmap.PROT_READ) == 0
    seen.clear()
    interrupted = action == "interrupt"
    ready = action == "ready"
    os.timerfd_settime_ns(timer, initial=45_000_000 if ready else 3_000_000_000)
    mask = (1 << timer) | (1 << idle)
    selected = c.c_ulong(mask)
    rows = (c.c_ulong * 2)(timer | 1 << 32 | 0xfeed << 48, idle | 1 << 32 | 0xfeed << 48)
    before = time.monotonic_ns()
    if interrupted:
        signal.setitimer(signal.ITIMER_REAL, .055)
    if nr in (23, 270):
        count = c.c_ulong((0xabcdef01 << 32) | (max(timer, idle) + 1))
        rc = lib.syscall(nr, count, c.byref(selected), None, None, address, guard if nr == 23 else pair)
    else:
        rc = lib.syscall(271, rows, 2, address, None, 8, guard)
    error = c.get_errno()
    elapsed = time.monotonic_ns() - before
    signal.setitimer(signal.ITIMER_REAL, 0)
    assert rc == (-1 if interrupted else int(ready)), (nr, action, rc, error)
    assert seen == ([signal.SIGALRM] if interrupted else [])
    if interrupted:
        assert error == errno.EINTR, error
    if nr in (23, 270):
        assert selected.value == (mask if interrupted else int(ready) << timer), selected
    else:
        assert list(rows) == [timer | 1 << 32 | int(ready) << 48, idle | 1 << 32], list(rows)
    remaining = limit[0] * scale + limit[1]
    if readonly:
        assert remaining == initial
        assert lib.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    elif action == "expire":
        assert remaining == 0 and elapsed >= 35_000_000, (nr, remaining, elapsed)
    else:
        assert 0 <= limit[1] < scale and 0 < remaining < initial, (nr, action, list(limit))
        assert (initial - remaining) * (1_000_000_000 // scale) <= elapsed + 2_000_000
    if ready:
        assert int.from_bytes(os.read(timer, 8), "little") == 1


empty = (c.c_ulong * 2)(0, 8)
for restart in (True, False):
    signal.siginterrupt(signal.SIGALRM, not restart)
    wait(270, "interrupt", pair=empty)
wait(270, "expire", pair=empty)
wait(270, "ready", pair=empty)
assert list(empty) == [0, 8]

for nr in (23, 270, 271):
    for restart in (True, False):
        signal.siginterrupt(signal.SIGALRM, not restart)
        wait(nr, "interrupt")
        wait(nr, "interrupt", readonly=True)
    wait(nr, "ready")
    wait(nr, "expire")
    wait(nr, "ready", readonly=True)
del limit
storage.close()
os.close(timer)
os.close(idle)
print("Timed file waits passed")
