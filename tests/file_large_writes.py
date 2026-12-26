"""Copied writes keep shared offsets and process limits across the worker size."""
import ctypes
import errno
import fcntl
import mmap
import os
import resource
import signal
import tempfile

lib = ctypes.CDLL(None, use_errno=True)
pattern = bytes(range(256)) * 257

with tempfile.TemporaryDirectory(dir="/tmp") as root:
    for fd in (os.memfd_create("write-size", flags=0),
               os.open(root + "/data", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)):
        alias = os.dup(fd)
        for size in (8192, 8193, 65536, 65537):
            data = pattern[:size]
            assert os.lseek(fd, 3, 0) == 3
            assert os.pwrite(alias, data, 64) == size
            assert os.pread(fd, size, 64) == data
            assert os.pwritev(fd, [data[:511], b"", data[511:]], 11) == size
            assert os.lseek(alias, 0, 1) == 3
            assert os.pread(alias, size, 11) == data
            assert os.writev(alias, [data[:317], data[317:]]) == size
            assert os.lseek(fd, 0, 1) == size + 3
            assert os.pread(fd, size, 3) == data
        fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND)
        last = os.fstat(fd).st_size
        assert os.pwritev(fd, [pattern[:4096], pattern[4096:65536]], 0) == 65536
        assert os.lseek(fd, 0, 1) == 65540
        assert os.pread(fd, 65536, last) == pattern[:65536]
        fcntl.fcntl(alias, fcntl.F_SETFL, 0)
        with mmap.mmap(-1, 65536, flags=mmap.MAP_PRIVATE) as area:
            area[:] = pattern[:65536]
            ptr = ctypes.addressof(ctypes.c_char.from_buffer(area))
            assert lib.mprotect(ctypes.c_void_p(ptr + 32768), 32768, 0) == 0
            assert lib.syscall(18, fd, ctypes.c_void_p(ptr), 65536, 0) == 32768
            assert lib.mprotect(ctypes.c_void_p(ptr + 32768), 32768, 3) == 0
        original = resource.getrlimit(resource.RLIMIT_FSIZE)
        previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (32768, original[1]))
            assert os.pwrite(fd, pattern[:65536], 0) == 32768
            assert lib.syscall(18, fd, pattern, 65536, 32768) == -1 and ctypes.get_errno() == errno.EFBIG
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, original)
            signal.signal(signal.SIGXFSZ, previous)
        os.close(alias)
        os.close(fd)

print("large writes passed")
