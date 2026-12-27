"""Offsets and byte counts on a warm executable and a mounted data file."""
import ctypes as c
import errno
import os

lib = c.CDLL(None, use_errno=True)
local = disk = 0
for name in ("/usr/bin/python3", "/input/data"):
    fd = os.open(name, os.O_RDONLY)
    alias = os.dup(fd)
    data = os.read(fd, 131072)
    assert len(data) == 131072
    st = (c.c_uint64 * 16)()
    assert lib.fstatfs(fd, st) == 0
    if st[10] & 1:
        if st[0] == 0x01021994:
            local += 1
        elif st[0] in (0xef53, 0x58465342):
            # Kernels and filesystems can decline NOWAIT. The worker
            # must honor the explicit flag and preserve the shared offset.
            try:
                prefix, suffix = bytearray(3), bytearray(5)
                got = os.preadv(fd, [prefix, suffix], 0, os.RWF_NOWAIT)
                assert got == 8 and prefix + suffix == data[:8]
                assert os.lseek(alias, 0, os.SEEK_CUR) == len(data)
                disk += 1
                local += 1
            except OSError as ex:
                assert ex.errno in (errno.EAGAIN, errno.EOPNOTSUPP, errno.EINVAL, errno.EPERM)
    for n in (1, 15, 4095, 4096, 8192, 65536):
        assert os.pread(alias, n, 9) == data[9:9+n]
        pieces = [bytearray(5), bytearray(n)]
        assert os.preadv(fd, pieces, 15) == n + 5
        assert b"".join(pieces) == data[15:20+n]
        assert os.lseek(fd, 0, os.SEEK_CUR) == len(data)
        os.lseek(fd, 24, os.SEEK_SET)
        assert os.readv(alias, pieces) == n + 5
        assert b"".join(pieces) == data[24:29+n]
        assert os.lseek(fd, 0, os.SEEK_CUR) == 29 + n
        os.lseek(alias, len(data), os.SEEK_SET)
    end = os.lseek(alias, 0, os.SEEK_END)
    assert os.pread(fd, 16, end) == b""
    assert os.readv(fd, [bytearray(1), bytearray(2)]) == 0
    assert os.lseek(alias, 0, os.SEEK_CUR) == end
    try:
        os.pwrite(fd, b"x", 0)
    except OSError as ex:
        assert ex.errno == errno.EBADF
    else:
        raise AssertionError("read-only description allowed a write")
    os.close(fd)
    os.close(alias)

print("read-only files passed", local, disk)
