"""FIONREAD with a shared offset, large holes and a read-only volume."""
import ctypes
import errno
import fcntl
import os
import struct
import termios


def check(file, alias, size):
    for position in (0, 1, size, size + 9, 2**31, 2**32 - 1, 2**32 + 2):
        assert os.lseek(file, position, 0) == position
        count = fcntl.ioctl(alias, termios.FIONREAD, bytes(4))
        assert count == struct.pack("I", (size - position) & 0xffffffff)
        assert os.lseek(file, 0, 1) == position


for file in (os.open("/tmp/available", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600),
             os.memfd_create("available")):
    alias = os.dup(file)
    for length in (9, 2**31, 2**32 + 7, 0):
        os.ftruncate(alias, length)
        check(file, alias, length)
    os.close(alias)
    os.close(file)

file = os.open("/input/test", os.O_RDONLY)
alias = os.dup(file)
check(file, alias, 13)
other = os.open("/input/test", os.O_PATH)
os.dup2(other, alias)
lib = ctypes.CDLL(None, use_errno=True)
assert lib.ioctl(alias, termios.FIONREAD, None) == -1 and ctypes.get_errno() == errno.EBADF
assert lib.ioctl(file, termios.FIONREAD, None) == -1 and ctypes.get_errno() == errno.EFAULT
os.close(file)
os.close(alias)
os.close(other)
print("file byte counts passed")
