"""Read an unregistered queue through live aliases on Linux and bVisor."""
import ctypes as c
import errno
import fcntl
import os
import socket
import struct
import sys
import termios


lib = c.CDLL(None, use_errno=True)
name = f"/status-{os.getpid()}".encode()


def create():
    fd = lib.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, (c.c_long * 8)(0, 4, 32))
    assert fd >= 0, c.get_errno()
    return fd


def record(size):
    return b"QSIZE:%-10d NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n" % size


def remaining(fd):
    return struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, bytes(4)))[0]


def controls():
    # The message payload is five bytes. The seekable status inode
    # still has an 80-byte extent and each open has its own cursor.
    assert os.lseek(alias, 0, os.SEEK_END) == 80 and remaining(fd) == 0
    assert os.lseek(fd, 20, os.SEEK_CUR) == 100 and remaining(alias) == -20
    assert os.lseek(alias, 0, os.SEEK_DATA) == 0
    assert os.lseek(fd, 7, os.SEEK_HOLE) == 80
    assert os.lseek(alias, 7, os.SEEK_SET) == 7
    assert remaining(fd) == 73 and remaining(other) == 80
    fcntl.ioctl(fd, termios.FIONBIO, struct.pack("i", 1))
    assert not os.get_blocking(alias) and os.get_blocking(other)
    attr = (c.c_long * 8)()
    assert lib.mq_getattr(alias, attr) == 0 and attr[:4] == [os.O_NONBLOCK, 4, 32, 2]
    assert fcntl.fcntl(alias, fcntl.F_SETFL, 0) == 0 and os.get_blocking(fd)


def check(fd, expected):
    assert os.pread(fd, 2048, 0) == expected
    first = bytearray(9)
    last = bytearray(b"!" * 128)
    assert os.preadv(fd, [first, bytearray(), last], 3) == len(expected) - 3
    assert first + last == expected[3:] + b"!" * (137 - len(expected) + 3)
    assert os.preadv(fd, [last], len(expected) - 1, os.RWF_HIPRI) == 1 and last[0] == 10
    assert os.pread(fd, 512, len(expected)) == b""


fd = create()
try:
    alias = os.dup(fd)
    other = lib.mq_open(name, os.O_RDONLY)
    writer = lib.mq_open(name, os.O_WRONLY)
    assert min(other, writer) >= 0
finally:
    assert lib.mq_unlink(name) == 0
second = create()
assert lib.mq_unlink(name) == 0
check(alias, record(0))
assert lib.mq_send(writer, b"hello", 5, 2) == 0
assert lib.mq_send(fd, b"", 0, 3) == 0
assert lib.mq_send(second, b"different", 9, 0) == 0

# mqueue timestamps have one-second granularity on some kernels.
os.utime(fd, (17, 17))
before = os.fstat(fd)
assert before.st_atime_ns == 17 * 10**9
assert os.pread(alias, 8, 0) == b"QSIZE:5 "
after = os.fstat(fd)
assert after.st_atime_ns > before.st_atime_ns and after.st_atime_ns == after.st_ctime_ns, (before, after)
assert os.read(fd, 7) == record(5)[:7]
for _ in range(int(sys.argv[1])):
    controls()
    check(alias, record(5))
a = bytearray(16)
b = bytearray(512)
assert os.readv(alias, [a, b]) == len(record(5)) - 7
assert (a + b)[:len(record(5)) - 7] == record(5)[7:]
assert os.read(fd, 2) == b""
assert os.read(other, 512) == record(5)
try:
    os.pread(writer, 20, 0)
except OSError as e:
    assert e.errno == errno.EBADF, e
else:
    raise AssertionError("write-only queue status was readable")

# Import every vector before copying even when the first has room
# for the entire status record.
data = c.create_string_buffer(90)
bad = (c.c_ulong * 4)(c.addressof(data), 90, 2**64 - 1, 8)
assert lib.preadv(alias, bad, 2, c.c_long(0)) == -1 and c.get_errno() == errno.EFAULT
assert not any(data.raw)

os.dup2(second, alias)
check(alias, record(9))
check(fd, record(5))
left, right = socket.socketpair()
with left, right:
    assert socket.send_fds(left, [b"x"], [fd]) == 1
    _, fds, _, _ = socket.recv_fds(right, 1, 1)
    assert len(fds) == 1
    assert lib.mq_send(fds[0], b"later", 5, 1) == 0
    check(fd, record(10))
    check(fds[0], record(10))
    os.close(fds[0])
for old in (fd, writer, alias, other, second):
    os.close(old)
