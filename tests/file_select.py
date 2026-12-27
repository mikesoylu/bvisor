"""Raw select and pselect6 descriptor sets, runnable on Linux and in runb."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import signal
import sys

nr = int(sys.argv[1])
assert nr in (23, 270)
lib = c.CDLL(None, use_errno=True)
word = c.c_ulong
pair = word * 2
words = word * 16
null_mask = pair(0, 8) if nr == 270 else None


def timeout():
    return pair(0, 0)


def check(read, write, error, expected, *, limit=None, mask=null_mask, wait=None):
    fds = read + write + error
    n = limit if limit is not None else max(fds) + 1
    arrays = []
    for group in (read, write, error):
        slots = words()
        for fd in group:
            slots[fd // 64] |= 1 << (fd % 64)
        arrays.append(slots)
    t = timeout() if wait is None else wait
    count = lib.syscall(nr, n, *arrays, t, mask)
    if isinstance(expected, int):
        assert count == -1 and c.get_errno() == expected, (nr, count, c.get_errno())
        return
    actual = [[fd for fd in sorted(set(fds)) if slots[fd // 64] >> (fd % 64) & 1]
              for slots in arrays]
    assert actual == [sorted(group) for group in expected], (nr, actual, expected)
    assert count == sum(map(len, expected)), (nr, count, actual)
    if wait is None:
        assert list(t) == [0, 0]


file = os.memfd_create("select")
reader, writer = os.pipe()
counter = os.eventfd(0, os.EFD_NONBLOCK)
check([file, reader], [file, writer], [file], ([file], [file, writer], []))
check([counter, reader], [], [], ([], [], []))
check([counter], [counter], [counter], ([], [counter], []))
# One buffer can receive multiple result sets. Read, write and exception
# stores are ordered even though the input must be captured only once.
for last in (False, True):
    bits = word((1 << file) | (1 << counter))
    dst = c.byref(bits)
    rc = lib.syscall(nr, max(file, counter) + 1, dst, dst, dst if last else None, timeout(), null_mask)
    assert rc == 3, (nr, rc, c.get_errno())
    expected = 0 if last else (1 << file) | (1 << counter)
    assert bits.value == expected, (nr, bits.value, expected)
# A short input gather must not leave a partial result in readfds.
bits = word((1 << reader) | (1 << file))
before = bits.value
rc = lib.syscall(nr, max(reader, file) + 1, c.byref(bits), None, c.c_void_p(1), timeout(), null_mask)
assert rc == -1 and c.get_errno() == errno.EFAULT and bits.value == before
long = pair(5, 0)
check([file], [file], [], ([file], [file], []), wait=long)
assert 0 < long[0] <= 5
# With no data ready, use the caller's timed sleep.
check([reader], [], [], ([], [], []), wait=pair(0, 5000 if nr == 23 else 5000000))

# nfds is larger than the allocated table. Keep both untouched words
# and an inaccessible page just beyond the caller's actual fd_set.
size = int(next(line for line in open("/proc/thread-self/status")
                if line.startswith("FDSize:")).split()[1])
if size < 1024:
    for _ in range(4):
        view = words(*([0] * (size // 64) + [0xdeadbeef] * ((1024 - size) // 64)))
        view[0] = (1 << file) | (1 << reader)
        assert lib.syscall(nr, 1024, view, None, None, timeout(), null_mask) == 1
        assert view[0] == 1 << file and all(v == 0xdeadbeef for v in view[size // 64:])
    page = mmap.PAGESIZE
    with mmap.mmap(-1, 2 * page, flags=mmap.MAP_PRIVATE) as mem:
        base = c.addressof(c.c_char.from_buffer(mem))
        pos = base + page - size // 8
        assert lib.mprotect(c.c_void_p(base + page), page, 0) == 0
        word.from_address(pos).value = (1 << file) | (1 << reader)
        assert lib.syscall(nr, 1024, c.c_void_p(pos), None, None, timeout(), null_mask) == 1
        assert word.from_address(pos).value == 1 << file
        assert lib.mprotect(c.c_void_p(base + page), page, mmap.PROT_READ) == 0
        bits = word((1 << file) | (1 << reader))
        rc = lib.syscall(nr, max(file, reader) + 1,
                         c.byref(bits), c.c_void_p(base + page), None, timeout(), null_mask)
        assert rc == -1 and c.get_errno() == errno.EFAULT
        assert bits.value == 1 << file

# The selector and pending signals belong to the caller. Sampling the
# same signalfd twice must leave the record available after both waits.
previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
selector = word(1 << (signal.SIGUSR1 - 1))
signalfd = lib.syscall(289, -1, c.byref(selector), 8, os.O_NONBLOCK)
assert signalfd >= 0
alias = os.dup(signalfd)
held = word(sum(1 << (s - 1) for s in signal.pthread_sigmask(signal.SIG_BLOCK, [])))
same = pair(c.addressof(held), 8)
check([signalfd, alias], [], [], ([], [], []), mask=same)
os.kill(os.getpid(), signal.SIGUSR1)
for _ in range(3):
    check([signalfd, alias], [file], [], ([signalfd, alias], [file], []), mask=same)
assert len(os.read(alias, 128)) == 128
check([signalfd, alias], [], [], ([], [], []))
if nr == 270:
    check([file], [], [], errno.EINVAL, mask=pair(c.addressof(held), 7))
    check([file], [], [], errno.EFAULT, mask=pair(1, 8))
    changed = word(held.value | (1 << (signal.SIGUSR2 - 1)))
    check([file], [], [], ([file], [], []), mask=pair(c.addressof(changed), 8))
    assert signal.SIGUSR2 not in signal.pthread_sigmask(signal.SIG_BLOCK, [])
signal.pthread_sigmask(signal.SIG_SETMASK, previous)
os.close(signalfd)
os.close(alias)
check([file, alias], [], [], errno.EBADF)

# The queue's depth and the capacity bound both apply through aliases,
# even after unlink. Sampling cannot consume the record or its priority.
name = b"/select-%d" % os.getpid()
attr = (c.c_long * 8)(0, 1, 16, 0)
q = lib.mq_open(name, os.O_RDWR | os.O_NONBLOCK | os.O_CREAT | os.O_EXCL, 0o600, attr)
assert q >= 0, c.get_errno()
assert lib.mq_unlink(name) == 0
twin = os.dup(q)
check([q, twin], [twin], [], ([], [twin], []))
assert lib.mq_send(q, b"x", 1, 7) == 0
check([q, twin], [twin], [], ([q, twin], [], []))
data = c.create_string_buffer(16)
priority = c.c_uint()
assert lib.mq_receive(twin, data, 16, c.byref(priority)) == 1
assert data.value == b"x" and priority.value == 7
check([q, twin], [twin], [], ([], [twin], []))
os.close(q)
os.close(twin)

# Reusing an alias cannot reuse its readiness. An O_PATH handle to the
# same inode has the Linux exceptional result and POLLNVAL in ppoll.
for memory in (file, os.memfd_create("select-noexec", 8)):
    path = os.open(f"/proc/self/fd/{memory}", os.O_PATH)
    assert os.fstat(path).st_ino == os.fstat(memory).st_ino
    slot = os.dup(memory)
    for _ in range(3):
        check([slot], [slot], [slot], ([slot], [slot], []))
        os.dup2(reader, slot)
        check([slot], [], [], ([], [], []))
        os.dup2(path, slot)
        check([slot], [slot], [slot], ([slot], [slot], [slot]))
        row = word(slot | (5 << 32))
        assert lib.syscall(271, c.byref(row), 1, timeout(), 0, 8) == 1 and row.value >> 48 == 32
        os.dup2(memory, slot)
        assert lib.syscall(271, c.byref(row), 1, timeout(), 0, 8) == 1 and row.value >> 48 == 5
        assert os.pwrite(slot, b"x", 0) == 1 and os.pread(memory, 1, 0) == b"x"
    os.close(slot)
    os.close(path)
    if memory != file:
        os.close(memory)

# Slot 520 stays valid when the soft limit falls below it. Replace
# the slot while keeping its number, and observe the new description.
high = fcntl.fcntl(file, fcntl.F_DUPFD_CLOEXEC, 520)
os.eventfd_write(counter, 5)
os.close(writer)
check([reader, high, counter], [high], [], ([reader, high, counter], [high], []))
assert os.eventfd_read(counter) == 5
os.dup2(counter, high)
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
check([file, high], [high], [], ([file], [high], []))
os.eventfd_write(counter, 2)
check([file, high], [high], [], ([file, high], [high], []))
assert os.eventfd_read(high) == 2
resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
for fd in (file, reader, counter, high):
    os.close(fd)
print("file selects passed")
