"""File range copy with caller offsets, aliasing, limits and partial stores."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import signal
import tempfile

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
pattern = bytes(range(256)) * 4097
limit = 1 << 20


def transfer(src, a, dst, b, size, flags=0, error=0):
    c.set_errno(0)
    n = lib.syscall(326, src, a, dst, b, c.c_ulong(size), flags)
    if error:
        assert n == -1 and c.get_errno() == error, (n, c.get_errno(), error)
    else:
        assert n >= 0, c.get_errno()
    return n


for kind in ("memfd", "tmpfs"):
    def opened():
        if kind == "memfd":
            return os.memfd_create("copy", os.MFD_ALLOW_SEALING)
        fd, name = tempfile.mkstemp(dir="/tmp")
        os.unlink(name)
        return fd

    source = opened()
    target = opened()
    left = os.dup(source)
    right = os.dup(target)
    assert os.write(source, pattern) == len(pattern)
    os.lseek(left, 0, 0)
    assert os.copy_file_range(source, target, limit) == limit
    assert os.lseek(left, 0, 1) == os.lseek(right, 0, 1) == limit
    assert os.pread(right, limit, 0) == pattern[:limit]

    for explicit_in, explicit_out in [(True, True), (False, True), (True, False), (False, False)]:
        os.lseek(left, 11, 0)
        os.lseek(right, 7, 0)
        start, end = c.c_int64(31), c.c_int64(17)
        offset_in = c.byref(start) if explicit_in else None
        offset_out = c.byref(end) if explicit_out else None
        i, j = (31 if explicit_in else 11), (17 if explicit_out else 7)
        assert transfer(source, offset_in, target, offset_out, 65537) == 65537
        assert os.pread(target, 65537, j) == pattern[i:i + 65537]
        assert start.value == 31 + 65537 * explicit_in and end.value == 17 + 65537 * explicit_out
        assert os.lseek(left, 0, 1) == 11 + 65537 * (not explicit_in)
        assert os.lseek(right, 0, 1) == 7 + 65537 * (not explicit_out)

    pos = c.c_int64(len(pattern) - 1)
    ptr = c.byref(pos)
    assert transfer(source, ptr, target, ptr, 20) == 1
    assert pos.value == len(pattern) and transfer(source, ptr, target, ptr, 1) == 0
    assert os.copy_file_range(source, target, 0) == 0
    assert os.copy_file_range(source, target, limit + 1, 0, 0) == limit + 1
    # Disjoint ranges in one description can share a single implicit cursor.
    end = len(pattern)
    assert os.copy_file_range(target, target, 29, 17, end) == 29
    assert os.pread(target, 29, end) == os.pread(target, 29, 17)
    os.lseek(right, 11, 0)
    assert os.copy_file_range(target, target, 31, None, end + 29) == 31
    assert os.lseek(right, 0, 1) == 42
    assert os.pread(target, 31, end + 29) == os.pread(target, 31, 11)
    os.lseek(right, end + 60, 0)
    assert os.copy_file_range(target, target, 13, 40, None) == 13
    assert os.lseek(right, 0, 1) == end + 73
    assert os.pread(target, 13, end + 60) == os.pread(target, 13, 40)
    offset = c.c_int64(13)
    transfer(target, c.byref(offset), target, c.byref(offset), 24, error=errno.EINVAL)
    assert offset.value == 13
    transfer(source, None, left, None, 1, error=errno.EINVAL)
    transfer(source, c.c_void_p(1), target, None, 1, error=errno.EFAULT)
    transfer(source, None, -1, None, 1, error=errno.EBADF)
    # The transfer can succeed even if storing a resulting offset
    # fails. The second offset still advances exactly once.
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
        cell = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
        page[:8] = (89).to_bytes(8, "little")
        assert lib.mprotect(cell, 4096, 1) == 0
        pos.value = 230
        transfer(source, cell, target, ptr, 31, error=errno.EFAULT)
        assert pos.value == 261 and os.pread(target, 31, 230) == pattern[89:120]

    old = resource.getrlimit(resource.RLIMIT_FSIZE)
    previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (29, old[1]))
        assert os.copy_file_range(source, target, 16, 0, 25) == 4
        transfer(source, None, right, None, 10, error=errno.EFBIG)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old)
        signal.signal(signal.SIGXFSZ, previous)

    if kind == "memfd":
        fcntl.fcntl(right, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
        transfer(source, None, target, None, 1, error=errno.EPERM)
    for fd in (source, left, target, right):
        os.close(fd)
print("file copies passed")
