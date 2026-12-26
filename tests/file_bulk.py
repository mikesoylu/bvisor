"""Large synchronous copies are single operations with independent queue limits."""
import ctypes as c
import errno
import mmap
import os
import resource
import signal

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
limit = 1 << 20
sample = bytes(range(256)) * 4096 + b"!"
fd = os.memfd_create("bulk", flags=0)
alias = os.dup(fd)
for n in (65537, 262144, limit, limit + 1):
    os.ftruncate(fd, 0)
    os.lseek(alias, 11, os.SEEK_SET)
    data = sample[:n]
    assert os.pwrite(fd, data, 0) == n
    assert os.pread(alias, n, 0) == data
    assert os.pwritev(alias, [data[:17], b"", data[17:]], 31) == n
    a, b = bytearray(n - 1), bytearray(b"?")
    assert os.preadv(fd, [a, b], 31) == n
    assert a + b == data
    assert os.lseek(fd, 0, os.SEEK_CUR) == 11
    assert os.writev(alias, [data[:111], data[111:]]) == n
    assert os.lseek(fd, 0, os.SEEK_CUR) == n + 11
    os.lseek(fd, 11, os.SEEK_SET)
    with mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE) as out:
        left, right = memoryview(out)[:17], memoryview(out)[17:]
        assert os.readv(alias, [left, right]) == n
        assert out[:] == data
        left.release()
        right.release()
    assert os.lseek(alias, 0, os.SEEK_CUR) == n + 11

# A short read after a large request must not copy the scratch tail.
os.ftruncate(fd, 90000)
guarded = bytearray(b"?" * limit)
assert os.preadv(fd, [guarded], 11) == 89989
assert guarded[:89989] == sample[:89989]
assert guarded[89989:] == b"?" * (limit - 89989)
# An output fault after a page boundary returns one completed prefix.
with mmap.mmap(-1, limit, flags=mmap.MAP_PRIVATE) as area:
    at = c.addressof(c.c_char.from_buffer(area))
    assert lib.mprotect(c.c_void_p(at + 65536), 4096, 0) == 0
    assert lib.syscall(17, fd, c.c_void_p(at), limit, 11) == 65536
    assert area[:65536] == sample[:65536]
    assert lib.mprotect(c.c_void_p(at + 65536), 4096, 3) == 0

# A file size limit remains in force on a full-size write.
old = resource.getrlimit(resource.RLIMIT_FSIZE)
handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
try:
    resource.setrlimit(resource.RLIMIT_FSIZE, (70000, old[1]))
    assert os.pwrite(alias, sample[:limit], 0) == 70000
    try:
        os.pwrite(alias, sample[:limit], 70000)
    except OSError as exc:
        assert exc.errno == errno.EFBIG
    else:
        raise AssertionError("write crossed RLIMIT_FSIZE")
finally:
    resource.setrlimit(resource.RLIMIT_FSIZE, old)
    signal.signal(signal.SIGXFSZ, handler)
os.close(alias)
os.close(fd)
print("bulk transfers passed")
