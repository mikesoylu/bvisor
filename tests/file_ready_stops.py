"""Already-ready file waits preserve masks, deadline copyout and short writes."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import select

lib = c.CDLL(None, use_errno=True)
ready = os.eventfd(1, os.EFD_NONBLOCK)
idle = os.eventfd(0, os.EFD_NONBLOCK)
slot = 520 if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024 else 31
alias = fcntl.fcntl(ready, fcntl.F_DUPFD_CLOEXEC, slot)
guard = c.c_ulong(0x1234000011112222)
top = max(ready, idle, alias)
words = c.c_ulong * (top // 64 + 1)


def bits(*numbers):
    mask = words()
    for n in numbers:
        mask[n // 64] |= 1 << (n % 64)
    return mask


def row(fd, result=0xfeed):
    return fd | (1 << 32) | (result << 48)


def check_time(limit, duration, scale):
    if limit is None:
        return
    if duration:
        assert 0 <= limit[1] < scale and 0 < limit[0] * scale + limit[1] <= duration * scale, list(limit)
    else:
        assert list(limit) == [0, 0], list(limit)


for _ in range(4):
    for duration in (0, 3, None):
        pair = (c.c_ulong * 2)(0, 8)
        for nr, last in ((23, guard), (270, None), (270, pair)):
            timeout = None if duration is None else (c.c_long * 2)(duration, 0)
            read = bits(ready, alias, idle)
            write = bits(idle)
            exc = bits(ready, idle)
            count = c.c_ulong((0x12345678 << 32) | (top + 1))
            rc = lib.syscall(nr, count, read, write, exc, timeout, last)
            assert rc == 3 and list(read) == list(bits(ready, alias)), (nr, rc, list(read))
            assert list(write) == list(bits(idle)) and list(exc) == list(bits())
            check_time(timeout, duration, 1_000_000 if nr == 23 else 1_000_000_000)
        for nr in ((7, 271) if duration is None else (271,)):
            rows = (c.c_ulong * 3)(row(ready), row(alias), row(idle))
            timeout = None if duration is None else (c.c_long * 2)(duration, 0)
            rc = lib.syscall(nr, rows, 3, -1 if nr == 7 else timeout, None, 8, guard)
            assert rc == 2 and list(rows) == [row(ready, 1), row(alias, 1), row(idle, 0)], (rc, list(rows))
            check_time(timeout, duration, 1_000_000_000)

# An immediate timeout clears stale output, even with no ready files.
read = bits(idle)
zero = (c.c_long * 2)()
assert lib.syscall(23, top + 1, read, None, None, zero, guard) == 0 and list(read) == list(bits())
rows = (c.c_ulong * 1)(row(idle))
assert lib.syscall(271, rows, 1, zero, None, 8, guard) == 0 and rows[0] == row(idle, 0)

# Exercise libc's wrapper with an absent signal mask as well.
ready_set = bits(ready)
assert lib.pselect(top + 1, ready_set, None, None, zero, None) == 1
assert list(ready_set) == list(bits(ready))

# A direct call with the reserved upper word is an ordinary query.
# A non-null sixth argument must still be imported at full width.
marked = c.c_ulong((0x52425053 << 32) | (top + 1))
assert lib.syscall(270, marked, bits(ready), None, None, zero, None) == 1
assert lib.syscall(270, top + 1, bits(ready), None, None, zero, c.c_void_p(1 << 56)) == -1
assert c.get_errno() == errno.EFAULT

# The first revents is stored before the second write faults.
pages = mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
rows = (c.c_ulong * 2).from_buffer(pages, 4096 - 8)
address = c.c_void_p(c.addressof(rows) + 8)
for nr in (7, 271):
    rows[:] = row(ready), row(idle)
    assert lib.mprotect(address, 4096, mmap.PROT_READ) == 0
    rc = lib.syscall(nr, rows, 2, -1 if nr == 7 else None, None, 8, guard)
    assert rc == -1 and c.get_errno() == errno.EFAULT, (rc, c.get_errno())
    assert list(rows) == [row(ready, 1), row(idle)], list(rows)
    assert lib.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0

# Prime a level-triggered set on the listener, then alternate between
# three APIs with short output. Each must pick up the previous turn.
with select.epoll() as ep:
    ep.register(ready, select.EPOLLIN)
    ep.register(alias, select.EPOLLIN)
    ep.register(idle, select.EPOLLIN)
    assert {fd for fd, _ in ep.poll(0)} == {ready, alias}
    output = (c.c_uint * 3)()
    order = []
    for _ in range(8):
        for nr in (232, 281, 441):
            rc = lib.syscall(nr, ep.fileno(), output, 1, None if nr == 441 else -1, None, guard)
            assert rc == 1 and output[0] == 1, (nr, rc, list(output))
            order.append(output[1])
    assert set(order[:2]) == {ready, alias} and order == order[:2] * 12, order
    # Copying the first event fails. The next call must still be safe
    # after a change via a duplicate of the original epoll handle.
    assert lib.mprotect(address, 4096, mmap.PROT_READ) == 0
    assert lib.syscall(232, ep.fileno(), address, 1, -1, None, guard) == -1
    assert c.get_errno() == errno.EFAULT
    assert lib.mprotect(address, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    with select.epoll.fromfd(os.dup(ep.fileno())) as other:
        other.unregister(alias)
    for _ in range(4):
        rc = lib.syscall(281, ep.fileno(), output, 1, -1, None, guard)
        assert rc == 1 and output[1] == ready
assert os.eventfd_read(ready) == 1
print("Ready file waits passed")
