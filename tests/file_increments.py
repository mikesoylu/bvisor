"""Counter writes preserve record order, short results and aliases."""
import ctypes
import errno
import fcntl
import os
import select
import struct
import time

def word(n):
    return struct.pack("=Q", n)


def fails(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (exc, code)
    else:
        raise AssertionError((fn, args))


maximum = (1 << 64) - 2
for flags in (0, os.EFD_NONBLOCK):
    fd = os.eventfd(0, flags | os.EFD_CLOEXEC)
    alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 520)
    saved = fcntl.fcntl(alias, fcntl.F_GETFL)
    for index in range(6):
        # POLLIN and POLLOUT can both be set before incrementing by one.
        assert os.write(fd, word(0x100000000 + index)) == 8
        assert os.writev(alias, [word(1)]) == 8
        assert os.eventfd_read(alias) == 0x100000001 + index
        assert os.writev(fd, [word(1)]) == 8
        assert os.write(alias, word(1)) == 8
        assert os.eventfd_read(fd) == 2
    # The kernel handles the individual records in order. Never coalesce.
    assert os.writev(alias, [word(3), word(4)]) == 16
    assert os.eventfd_read(fd) == 7
    # Distinct records must remain distinct, even when the total would
    # overflow. Only the completed prefix counts and wakes readers.
    for count in (2, 3, 4, 8, 16, 64, 255, 1024):
        parts = [word(n % 3) for n in range(count)]
        assert os.writev(fd if count % 2 else alias, parts) == count * 8
        assert os.eventfd_read(alias) == sum(n % 3 for n in range(count))
    assert os.writev(alias, [word(maximum - 3), word(3)]) == 16
    assert os.eventfd_read(fd) == maximum
    assert os.writev(fd, [word(9), word(maximum + 1), word(7)]) == 8
    assert os.eventfd_read(alias) == 9
    fails(errno.EINVAL, os.writev, alias, [word(maximum + 1), word(1)])
    assert os.writev(alias, [word(4), b"x", word(5)]) == 8
    assert os.eventfd_read(fd) == 4
    if flags:
        assert os.writev(fd, [word(maximum - 1), word(0), word(3), word(1)]) == 16
        assert os.eventfd_read(alias) == maximum - 1
        assert os.writev(alias, [word(maximum), word(2)]) == 8
        fails(errno.EAGAIN, os.writev, fd, [word(2), word(0)])
        assert os.eventfd_read(fd) == maximum
    fails(errno.EINVAL, os.write, fd, word(maximum + 1))
    fails(errno.EINVAL, os.write, alias, b"short")
    lib = ctypes.CDLL(None, use_errno=True)
    assert lib.write(fd, None, 8) == -1 and ctypes.get_errno() == errno.EFAULT
    assert select.select([fd], [], [], 0)[0] == []
    assert os.write(alias, word(maximum)) == 8
    if flags:
        fails(errno.EAGAIN, os.write, fd, word(1))
        fails(errno.EAGAIN, os.writev, alias, [word(maximum)])
        assert os.write(fd, word(0)) == 8
    assert os.eventfd_read(fd) == maximum
    assert fcntl.fcntl(alias, fcntl.F_GETFL) == saved
    os.close(alias)
    os.close(fd)

fd = os.eventfd(0, os.EFD_SEMAPHORE | os.EFD_NONBLOCK)
assert os.writev(fd, [word(1), word(2)]) == 16
assert [os.eventfd_read(fd) for _ in range(3)] == [1, 1, 1]
fails(errno.EAGAIN, os.eventfd_read, fd)
os.close(fd)

# A writer on a full blocking counter must sleep while another task
# can still make progress and drain it.
fd = os.eventfd(0, 0)
os.eventfd_write(fd, maximum)
pid = os.fork()
if pid == 0:
    time.sleep(.05)
    os._exit(int(os.eventfd_read(fd) != maximum))
assert os.write(fd, word(5)) == 8
assert os.waitpid(pid, 0) == (pid, 0)
assert os.eventfd_read(fd) == 5
os.close(fd)
print("counter writes passed")
