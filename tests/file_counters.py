"""A ready counter returns one eight-byte value through every alias."""
import errno
import fcntl
import os
import resource
import select
import time


def check_error(fd, count, code):
    try:
        os.read(fd, count)
    except OSError as e:
        assert e.errno == code, e
    else:
        raise AssertionError((fd, count, code))


def check_value(fd, value):
    left = bytearray(3)
    right = bytearray(b"x" * 17)
    assert os.readv(fd, [left, right]) == 8
    assert left + right == value.to_bytes(8, "little") + b"x" * 12, (left, right)


def alias(fd):
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520 if limit > 520 else 32)


for semaphore in (0, os.EFD_SEMAPHORE):
    fd = os.eventfd(3, os.EFD_NONBLOCK | semaphore)
    other = alias(fd)
    check_error(fd, 7, errno.EINVAL)
    check_value(fd, 1 if semaphore else 3)
    if semaphore:
        assert os.eventfd_read(other) == 1
        assert os.eventfd_read(fd) == 1
    check_error(other, 8, errno.EAGAIN)
    os.eventfd_write(fd, 2)
    check_value(other, 1 if semaphore else 2)
    if semaphore:
        assert os.eventfd_read(fd) == 1
    check_error(fd, 8, errno.EAGAIN)
    assert not os.get_blocking(fd)
    os.close(other)
    os.close(fd)

fd = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
other = alias(fd)
for target in (fd, other):
    os.timerfd_settime_ns(fd, initial=1000000)
    assert select.select([other], [], [], 2)[0] == [other]
    check_error(fd, 4, errno.EINVAL)
    check_value(target, 1)
    check_error(fd, 8, errno.EAGAIN)
    assert not os.get_blocking(other)
os.close(other)
os.close(fd)

# An empty blocking read must leave the supervisor free to run the writer.
fd = os.eventfd(0, 0)
other = alias(fd)
child = os.fork()
if not child:
    time.sleep(.02)
    assert os.get_blocking(other)
    os.eventfd_write(other, 9)
    os._exit(0)
assert os.eventfd_read(fd) == 9
assert os.waitpid(child, 0) == (child, 0)
assert os.get_blocking(fd)
os.close(other)
os.close(fd)
check_error(fd, 8, errno.EBADF)
print("counter reads passed")
