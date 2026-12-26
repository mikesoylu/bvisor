"""F_DUPFD lower bounds in and above the virtual descriptor range."""
import errno
import fcntl
import os
import resource

limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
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
