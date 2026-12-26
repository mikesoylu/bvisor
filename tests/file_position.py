"""Partial positional I/O and shared offsets on private files."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import signal
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def error(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (fn, exc.errno, code)
    else:
        raise AssertionError((fn, args))


payload = bytes(range(256)) * 264
for fd in (os.memfd_create("data", os.MFD_ALLOW_SEALING),
           os.open("/tmp/data", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)):
    alias = os.dup(fd)
    os.write(fd, payload)
    os.lseek(fd, 105, 0)
    for size in (0, 23, 4096, 65536, len(payload), len(payload) + 1):
        assert os.pread(alias, size, 0) == payload[:size]
    assert os.pread(fd, 32, len(payload) + 1) == b""
    assert os.pread(fd, 32, len(payload) - 8) == payload[-8:]
    error(errno.EINVAL, os.pread, fd, 1, -1)
    first, second = bytearray(7), bytearray(5027)
    assert os.preadv(alias, [first, bytearray(), second], 32) == 5034
    assert first + second == payload[32:5066]
    assert os.preadv(alias, [first, second], len(payload) - 4) == 4
    assert first[:4] == payload[-4:]
    # Overlap must be applied in iovec order, even across page splits.
    overlap = bytearray(b"!" * 6200)
    views = [memoryview(overlap)[1000:5101], memoryview(overlap)[:1200]]
    assert os.preadv(fd, views, 33) == 5301
    assert overlap[:1200] == payload[4134:5334]
    assert overlap[1200:5101] == payload[233:4134]
    assert overlap[5101:] == b"!" * 1099
    overlap[:] = b"?" * len(overlap)
    assert os.preadv(alias, views, len(payload) - 4111) == 4111
    assert overlap[:10] == payload[-10:] and overlap[10:1000] == b"?" * 990
    assert overlap[1000:5101] == payload[-4111:-10] and overlap[5101:] == b"?" * 1099
    assert os.lseek(alias, 0, 1) == 105
    assert os.pwrite(alias, b"start", 0) == 5
    assert os.pwritev(alias, [b"one", b"", b"two"], 5) == 6
    assert os.pread(fd, 11, 0) == b"startonetwo"
    assert os.pwrite(fd, payload[:8193], 100) == 8193
    assert os.lseek(alias, 0, 1) == 105
    assert os.preadv(fd, [first], -1) == 7
    assert os.lseek(alias, 0, 1) == 112
    # The first page can complete even when the second is inaccessible.
    with mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE) as area:
        at = c.addressof(c.c_char.from_buffer(area))
        assert lib.mprotect(c.c_void_p(at + 4096), 4096, 0) == 0
        assert lib.syscall(17, fd, c.c_void_p(at), 8192, 0) == 4096
        assert area[:5] == b"start"
        assert lib.syscall(17, fd, c.c_void_p(at + 4096), 1, 0) == -1 and c.get_errno() == errno.EFAULT
        assert lib.mprotect(c.c_void_p(at + 4096), 4096, 3) == 0
    for hint in (os.RWF_HIPRI, os.RWF_DSYNC, os.RWF_SYNC, os.RWF_DSYNC | os.RWF_SYNC):
        a, b = bytearray(2), bytearray(3)
        assert os.preadv(fd, [a, b], 0, hint) == 5 and a + b == b"start"
        assert os.pwritev(alias, [b"st", b"art"], 0, hint) == 5
    before = os.lseek(fd, 0, 1)
    fcntl.fcntl(fd, fcntl.F_SETFL, os.O_APPEND)
    assert os.pwrite(alias, b"tail", 0) == 4
    assert os.pwritev(alias, [b"+", b"more"], 1, os.RWF_SYNC) == 5
    assert os.lseek(fd, 0, 1) == before
    assert os.writev(fd, [b"en", b"d"]) == 3
    assert os.lseek(alias, 0, 1) == len(payload) + 12
    assert os.pread(fd, 12, len(payload)) == b"tail+moreend" and os.pread(fd, 5, 0) == b"start"
    # A per-call append does not change the open description flags.
    fcntl.fcntl(fd, fcntl.F_SETFL, 0)
    assert os.pwritev(fd, [b"!"], 0, os.RWF_APPEND) == 1
    assert os.pread(fd, 1, len(payload) + 12) == b"!"
    assert not (fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND)
    os.close(alias)
    os.close(fd)

fd = os.open("/tmp/data", os.O_WRONLY)
error(errno.EBADF, os.pread, fd, 2, 0)
seen = []
signal.signal(signal.SIGXFSZ, lambda sig, frame: seen.append(sig))
resource.setrlimit(resource.RLIMIT_FSIZE, (32, 32))
error(errno.EFBIG, os.pwrite, fd, b"x", 33)
for _ in range(100):
    if seen:
        break
    time.sleep(0.002)
assert seen == [signal.SIGXFSZ], seen
assert os.pwrite(fd, b"xy", 31) == 1
os.close(fd)
print("positioned I/O passed")
