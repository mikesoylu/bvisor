"""A queue's open status and each descriptor's execution flag are independent."""
import ctypes as c
import fcntl
import os
import sys
import threading


lib = c.CDLL(None, use_errno=True)
name = b"/slot-" + os.urandom(8).hex().encode()
flags = os.O_CLOEXEC | os.O_RDWR | os.O_NONBLOCK
fd = lib.mq_open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, (c.c_long * 8)(0, 1, 8))
assert fd >= 0, c.get_errno()


def bit(slot):
    return fcntl.fcntl(slot, fcntl.F_GETFD)


def change(slot, value):
    assert fcntl.fcntl(slot, fcntl.F_SETFD, value) == 0


try:
    other = lib.mq_open(name, flags)
    assert other >= 0
    low = fcntl.fcntl(fd, fcntl.F_DUPFD, 40)
    high = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 536)
    slots = (fd, other, low, high)

    def bits():
        return tuple(map(bit, slots))

    assert bits() == (1, 1, 0, 1)
    for i in range(24):
        value = i & 1
        change(fd, value)
        change(fd, value)
        change(low, value ^ 1)
        assert bits() == (value, 1, value ^ 1, 1)
    assert fcntl.fcntl(low, fcntl.F_GETFL) & os.O_NONBLOCK
    os.dup2(other, low)
    os.dup2(fd, high, inheritable=False)
    assert bits() == (1, 1, 0, 1)
    assert lib.mq_send(low, b'hello', 5, 0) == 0
    data = c.create_string_buffer(8)
    assert lib.mq_receive(high, data, 8, None) == 5 and data.raw[:5] == b'hello'

    # A fork copies the per-slot flags but can still modify status.
    child = os.fork()
    if not child:
        change(high, 0)
        change(low, 1)
        assert bits() == (1, 1, 1, 0)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    assert bits() == (1, 1, 0, 1)

    # When a shared table becomes private the cached bit expires.
    worker = threading.Thread(target=change, args=(fd, 0))
    worker.start()
    worker.join()
    assert bits() == (0, 1, 0, 1)
    change(fd, 1)
    assert bits() == (1, 1, 0, 1)
    os.close(other)
    os.close(low)
    os.close(high)
    os.close(fd)

    # Force reuse of the same number by independent queue descriptions
    # and by non-queue files. No old watch can authorize a replacement.
    for i in range(72):
        source = lib.mq_open(name, flags)
        assert source >= 0
        change(source, 0)
        assert bit(source) == 0
        os.close(source)
        other = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        assert bit(other) == 1
        os.close(other)
    live = lib.mq_open(name, flags)
    gone = fcntl.fcntl(live, fcntl.F_DUPFD_CLOEXEC, 38)
    keep = fcntl.fcntl(live, fcntl.F_DUPFD, 44)
finally:
    assert lib.mq_unlink(name) == 0

# One surviving alias must not keep a close-on-exec sibling visible.
code = """
import errno, fcntl, os, sys
gone, keep = map(int, sys.argv[1:])
try:
    fcntl.fcntl(gone, fcntl.F_GETFD)
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError(gone)
assert fcntl.fcntl(keep, fcntl.F_GETFD) == 0
os.close(keep)
"""
os.execv(sys.executable, [sys.executable, "-ISB", "-c", code, str(gone), str(keep)])
