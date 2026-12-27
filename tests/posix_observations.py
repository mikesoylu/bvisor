"""Private queue shape, aliases, last close, stale fd numbers and copy faults."""
import ctypes as c
import errno
import os

lib = c.CDLL(None, use_errno=True)
Attr = c.c_long * 8
name = b"/shape-" + os.urandom(8).hex().encode()
data = c.create_string_buffer(128)


def attributes(fd, flags, limit, size, pending):
    current = Attr()
    assert lib.mq_getattr(fd, current) == 0, c.get_errno()
    assert current[:4] == [flags, limit, size, pending], (fd, current[:4], flags, limit, size, pending)


for extra in (0, os.O_CLOEXEC):
    flags = os.O_RDWR | extra
    fd = lib.mq_open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, Attr(0, 3, 32))
    assert fd >= 0, c.get_errno()
    alias = os.dup(fd)
    other = lib.mq_open(name, flags)
    assert other >= 0 and lib.mq_unlink(name) == 0
    os.close(fd)
    for index in range(12):
        attributes(alias, 0, 3, 32, 0)
        assert lib.mq_send(other, b"low", 3, 1) == 0
        attributes(alias, 0, 3, 32, 1)
        assert lib.mq_send(alias, b"high", 4, 3) == 0
        attributes(alias, 0, 3, 32, 2)
        assert lib.mq_receive(alias, data, 32, None) == 4 and data.raw[:4] == b"high"
        attributes(alias, 0, 3, 32, 1)
        assert lib.mq_receive(alias, c.c_void_p(1), 32, None) == -1 and c.get_errno() == errno.EFAULT
        attributes(alias, 0, 3, 32, 0)
    child = os.fork()
    if not child:
        assert lib.mq_setattr(alias, Attr(os.O_NONBLOCK), None) == 0
        assert lib.mq_send(alias, b"child", 5, 3) == 0
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    attributes(alias, os.O_NONBLOCK, 3, 32, 1)
    attributes(other, 0, 3, 32, 1)
    os.close(other)
    for i in range(72):
        length = 64 + i % 5
        opened = lib.mq_open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, Attr(0, 2, length))
        assert opened >= 0 and lib.mq_unlink(name) == 0
        if i == 0:
            attributes(alias, os.O_NONBLOCK, 3, 32, 1)
        os.dup2(opened, alias)
        os.close(opened)
        attributes(alias, 0, 2, length, 0)
        attributes(alias, 0, 2, length, 0)
        assert lib.mq_send(alias, b"x", 1, 0) == 0
        attributes(alias, 0, 2, length, 1)
    os.close(alias)
print("queue attributes passed")
