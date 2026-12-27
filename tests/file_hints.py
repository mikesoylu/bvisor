"""Inode write lifetime tests for native amd64 Linux and runb."""
import ctypes
import errno
import os
import socket
import tempfile


lib = ctypes.CDLL(None, use_errno=True)


def hint(fd, value=None, *, command=None, bad=False, error=0):
    op = command if command is not None else 1035 if value is None else 1036
    data = ctypes.c_uint64(-1 if value is None else value)
    ctypes.set_errno(0)
    result = lib.syscall(72, fd, ctypes.c_ulong(0x100000000 | op), None if bad else ctypes.byref(data))
    assert (result, ctypes.get_errno()) == (-int(bool(error)), error), (fd, op, result, ctypes.get_errno())
    return data.value


with tempfile.TemporaryDirectory() as root:
    path = root + "/one"
    other = root + "/two"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.link(path, other)
    alias = os.dup(fd)
    second = os.open(other, os.O_RDONLY)
    pathfd = os.open(path, os.O_PATH)
    assert hint(fd) == 0
    for cmd in (1035, 1036, 1037, 1038):
        hint(-1, command=cmd, bad=True, error=errno.EBADF)
        hint(pathfd, command=cmd, bad=True, error=errno.EBADF)
        hint(alias, command=cmd, bad=True, error=errno.EFAULT if cmd < 1037 else errno.EINVAL)
    for value in range(6):
        hint(second, value)
        assert hint(alias) == hint(fd) == value
    for invalid in (6, 1 << 32, (1 << 64) - 1):
        hint(fd, invalid, error=errno.EINVAL)
        assert hint(second) == 5
    child = os.fork()
    if not child:
        assert hint(alias) == 5
        hint(second, 2)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    assert hint(fd) == 2
    for f in (alias, fd, second, pathfd):
        os.close(f)
    os.unlink(path)
    reopened = os.open(other, os.O_RDONLY)
    assert hint(reopened) == 2
    os.unlink(other)
    replaced = os.open(other, os.O_CREAT | os.O_RDWR, 0o600)
    assert hint(replaced) == 0 and hint(reopened) == 2
    hint(reopened, 0)
    os.close(reopened)
    os.close(replaced)
    for fd in (os.open(root, os.O_DIRECTORY), os.memfd_create("private")):
        hint(fd, 4)
        assert hint(fd) == 4
        hint(fd, 0)
        assert hint(fd) == 0
        os.close(fd)
reader, writer = os.pipe()
hint(writer, 1)
assert hint(reader) == 1
os.close(writer)
os.set_blocking(reader, False)
assert os.read(reader, 1) == b""
hint(reader, 0)
os.close(reader)
with socket.socket(socket.AF_UNIX) as endpoint:
    hint(endpoint.fileno(), 3)
    assert hint(endpoint.fileno()) == 3
    hint(endpoint.fileno(), 0)
print("write hints passed")
