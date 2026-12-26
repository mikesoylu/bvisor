"""Atomic dup and F_DUPFD searches across the virtual descriptor range."""
import ctypes
import errno
import fcntl
import os
import resource

limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
# No target is specified. A zero lower bound must select the first
# available slot. Ignore all unused arguments to dup, including the
# third word which would hold a minimum on fcntl.
lib = ctypes.CDLL(None, use_errno=True)
fd = os.memfd_create("ordinary")
assert os.write(fd, b"abcdefgh") == 8
empty = os.dup(fd)
busy = os.dup(fd)
os.close(empty)
operations = (
    (lambda: lib.syscall(32, fd, 1030, 500, 0, 0, 7), True),
    (lambda: fcntl.fcntl(fd, fcntl.F_DUPFD, 0), True),
    (lambda: fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 0), False),
)
for op, inheritable in operations:
    for _ in range(8):
        alias = op()
        assert alias == empty, (alias, empty)
        assert os.lseek(fd, 2, os.SEEK_SET) == 2
        assert os.read(alias, 2) == b"cd"
        assert os.lseek(busy, 0, os.SEEK_CUR) == 4
        assert os.get_inheritable(alias) == inheritable
        os.close(alias)
os.close(fd)
os.close(busy)

pairs = 0
# A sparse lower bound searches upward, skipping occupied slots.
# The source has no link, so later metadata queries cannot import a
# missed alias from its pathname. Include an above-range source.
for low in (512, 520, 1022, 1024, 4096):
    if low + 1 >= limit:
        continue
    source = os.memfd_create("alias")
    assert os.write(source, b"0123") == 4
    for minimum in (-1, limit):
        if minimum > 0x7fffffff:
            continue
        try:
            fcntl.fcntl(source, fcntl.F_DUPFD, minimum)
        except OSError as exc:
            assert exc.errno == errno.EINVAL
        else:
            raise AssertionError(minimum)
    first = fcntl.fcntl(source, fcntl.F_DUPFD, low)
    second = fcntl.fcntl(first if low >= 1024 else source, fcntl.F_DUPFD_CLOEXEC, low)
    os.close(source)
    assert (first, second) == (low, low + 1)
    assert os.get_inheritable(first) and not os.get_inheritable(second)
    assert os.lseek(first, 1, 0) == 1 and os.read(second, 2) == b"12"
    os.close(first)
    assert os.lseek(second, 0, 1) == 3 and os.read(second, 1) == b"3"
    assert fcntl.fcntl(second, fcntl.F_GETFD) == fcntl.FD_CLOEXEC
    os.close(second)
    pairs += 1

print(pairs)
