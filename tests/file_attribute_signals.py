"""File size, hole punching and metadata changes through a high alias."""
import ctypes
import fcntl
import os
import resource
import signal
import stat


def alarm(*_):
    global received
    received += 1


lib = ctypes.CDLL(None, use_errno=True)
lib.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
name = "/tmp/attributes"
file = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
alias = fcntl.fcntl(file, fcntl.F_DUPFD_CLOEXEC, 520 if limit > 520 else 32)
received = 0
signal.signal(signal.SIGALRM, alarm)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, .0005, .0005)
try:
    for i in range(256):
        mode = 0o600 | (i & 0o77)
        os.ftruncate(alias, 64)
        assert os.pwrite(file, b"abcdef", 6) == 6
        assert lib.fallocate(alias, 3, 7, 4) == 0, ctypes.get_errno()
        assert os.pread(file, 6, 6) == b"a\0\0\0\0f"
        os.truncate(name, 9)
        os.fchmod(alias, mode)
        os.fchown(file, -1, -1)
        os.utime(alias, ns=(2 * i, 2 * i + 1))
        result = os.stat(name)
        assert result.st_size == 9 and stat.S_IMODE(result.st_mode) == mode
        assert result.st_atime_ns == 2 * i and result.st_mtime_ns == 2 * i + 1
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
    os.close(file)
    os.close(alias)
assert received
print("attribute changes passed")
