"""Compare raw Linux/amd64 vector reads on two generations of one queue name."""
import ctypes as c
import errno
import os
import struct


lib = c.CDLL(None, use_errno=True)
name = f"/old-queue-{os.getpid()}".encode()
path = b"/dev/mqueue" + name


def create():
    fd = lib.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, (c.c_long * 8)(0, 2, 16))
    assert fd >= 0, c.get_errno()
    return fd


def arm(fd):
    assert lib.syscall(244, fd, struct.pack("=Qii48x", 0, 0, 1)) == 0, c.get_errno()


def record(size, pid):
    return b"QSIZE:%-10d NOTIFY:%-5d SIGNO:0     NOTIFY_PID:%-6d\n" % (size, int(pid != 0), pid)


def check(fd, nr, lo, hi, flags, expected):
    buf = c.create_string_buffer(80)
    addr = c.addressof(buf)
    vec = (c.c_ulong * 4)(addr, 17, addr + 17, 63)
    n = lib.syscall(nr, fd, vec, 2, c.c_long(lo), c.c_long(hi), flags)
    if isinstance(expected, int):
        assert n == -1 and c.get_errno() == expected, (nr, lo, flags, n, c.get_errno())
    else:
        assert n == len(expected) and buf[:n] == expected, (nr, lo, flags, n, buf[:n], expected)


old = create()
assert lib.mq_send(old, b"sample", 6, 1) == 0
ready, publish = os.pipe()
wait, release = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready)
    os.close(release)
    arm(old)
    assert os.write(publish, b"+") == 1
    assert os.read(wait, 1) == b"+"
    os._exit(0)
os.close(publish)
os.close(wait)
linked = True
try:
    assert os.read(ready, 1) == b"+"
    reader = os.open(path, os.O_RDONLY)
    alias = os.dup(old)
    assert lib.mq_unlink(name) == 0
    linked = False
    new = create()
    linked = True
    arm(new)
    assert os.fstat(reader).st_ino != os.fstat(new).st_ino
    first = record(6, child)
    second = record(0, os.getpid())
    for fd in (old, reader, alias):
        assert os.lseek(fd, 9, os.SEEK_SET) == 9
        check(fd, 295, 0, 1, 0, first)
        check(fd, 327, 17, -1, 1, first[17:])
        check(fd, 295, -1, -1, 0, errno.EINVAL)
        check(fd, 327, 0, 0, 8, errno.EOPNOTSUPP)
        assert os.lseek(fd, 0, os.SEEK_CUR) == 9
        check(fd, 327, -1, -1, 1, first[9:])
        assert os.lseek(fd, 0, os.SEEK_CUR) == len(first)
    check(new, 327, 0, 1, 1, second)
finally:
    if linked:
        assert lib.mq_unlink(name) == 0
    os.write(release, b"+")
    assert os.waitpid(child, 0) == (child, 0)

# The child's exit clears its reservation on the detached queue only.
check(alias, 327, 0, 0, 0, record(6, 0))
check(new, 327, 0, 1, 1, second)
for fd in (ready, release, reader, alias, old, new):
    os.close(fd)
print("Detached queues passed")
