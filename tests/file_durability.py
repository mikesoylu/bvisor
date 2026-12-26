"""Exercise durability calls on a file, its parent, and reassigned slots."""
import ctypes as c
import errno
import os
import sys

lib = c.CDLL(None, use_errno=True)


def flush(fd):
    os.fsync(fd)
    os.fdatasync(fd)
    assert lib.syscall(277, fd, c.c_long(0), c.c_long(0), 7) == 0
    assert lib.syscall(277, fd, c.c_long(-1), c.c_long(10), 1) == -1
    assert c.get_errno() == errno.EINVAL


for path in sys.argv[1:]:
    directory = os.open(path, os.O_DIRECTORY)
    alias = os.dup(directory)
    flush(alias)
    os.close(alias)
    fd = os.open("sample", os.O_CREAT | os.O_RDWR, 0o600, dir_fd=directory)
    alias = os.dup(fd)
    assert os.write(alias, b"result") == 6
    flush(fd)
    assert os.lseek(alias, 0, 1) == 6
    os.dup2(directory, fd)
    flush(fd)
    os.close(fd)
    os.close(alias)
    pin = os.open("sample", os.O_PATH, dir_fd=directory)
    for nr in (74, 75, 277):
        assert lib.syscall(nr, pin, 0, 0, 0) == -1 and c.get_errno() == errno.EBADF
    os.close(pin)
    os.close(directory)

print("durability calls passed")
