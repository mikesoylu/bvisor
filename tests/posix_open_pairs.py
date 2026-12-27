"""Independent opens share queue occupancy but never status or access mode."""
import ctypes as c
import errno
import os
import select

lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
name = b"/readers-" + os.urandom(8).hex().encode()
buf = c.create_string_buffer(32)


def check(fd, flags, count):
    actual = Attr()
    assert lib.mq_getattr(fd, actual) == 0, c.get_errno()
    assert actual[:4] == [flags, 2, 32, count], (fd, actual[:4], count)


def pair():
    reader = lib.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDONLY | os.O_NONBLOCK, 0o600, Attr(0, 2, 32))
    writer = lib.mq_open(name, os.O_WRONLY)
    peek = lib.mq_open(name, os.O_RDWR | os.O_CLOEXEC)
    assert min(reader, writer, peek) >= 0 and lib.mq_unlink(name) == 0
    return reader, writer, peek


reader, writer, peek = pair()
for i in range(32):
    check(reader, os.O_NONBLOCK, 0)
    assert lib.mq_send(writer, b"one", 3, 0) == 0
    check(peek, 0, 1)
    assert select.select([reader], [writer], [], 0) == ([reader], [writer], [])
    assert lib.mq_receive(reader, buf, 32, None) == 3 and buf.raw[:3] == b"one"
    check(writer, 0, 0)
    assert lib.mq_receive(reader, buf, 32, None) == -1 and c.get_errno() == errno.EAGAIN
assert lib.mq_send(reader, b"bad", 3, 0) == -1 and c.get_errno() == errno.EBADF
assert lib.mq_receive(writer, buf, 32, None) == -1 and c.get_errno() == errno.EBADF
assert lib.mq_setattr(peek, Attr(os.O_NONBLOCK), None) == 0
check(peek, os.O_NONBLOCK, 0)
check(writer, 0, 0)

# Keep both unlinked queues alive with identical limits. Replace the
# first writer's number with another queue's writer while the first
# reader is still observing a different message.
r2, w2, p2 = pair()
assert lib.mq_send(writer, b"old", 3, 0) == 0
os.dup2(w2, writer)
os.close(w2)
check(writer, 0, 0)
check(reader, os.O_NONBLOCK, 1)
assert lib.mq_send(writer, b"new", 3, 0) == 0
assert lib.mq_receive(reader, buf, 32, None) == 3 and buf.raw[:3] == b"old"
check(p2, 0, 1)
check(peek, os.O_NONBLOCK, 0)
assert lib.mq_receive(r2, buf, 32, None) == 3 and buf.raw[:3] == b"new"
for fd in (reader, writer, peek, r2, p2):
    os.close(fd)
print("independent opens passed")
