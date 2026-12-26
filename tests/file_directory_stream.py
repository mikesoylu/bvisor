"""Keep a native directory description intact across aliases and renames."""
import ctypes
import errno
import fcntl
import os
import sys

lib = ctypes.CDLL(None, use_errno=True)
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOATIME


def batch(fd):
    data = ctypes.create_string_buffer(4096)
    count = lib.syscall(217, fd, data, len(data))
    assert count >= 0, ctypes.get_errno()
    names = []
    offset = 0
    while offset < count:
        length = int.from_bytes(data.raw[offset+16:offset+18], "little")
        assert 20 <= length <= count-offset
        names.append(data.raw[offset+19:offset+length].split(b"\0")[0])
        offset += length
    return sorted(names)


def check(top):
    os.mkdir(top)
    with open(top + "/first", "xb") as out:
        out.write(b"x")
    fd = os.open(top, flags)
    first = os.stat("first", dir_fd=fd)
    original = os.fstat(fd)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NOATIME
    alias = os.dup(fd)
    assert batch(alias) == [b".", b"..", b"first"]
    assert batch(fd) == []
    os.rename(top, top + "-old")
    os.mkdir(top)
    replacement = os.open(top, flags)
    assert os.fstat(replacement).st_ino != original.st_ino
    os.dup2(replacement, fd)
    os.close(replacement)
    assert os.fstat(alias).st_ino == original.st_ino
    assert os.stat("first", dir_fd=alias).st_ino == first.st_ino
    assert batch(fd) == [b".", b".."]
    assert batch(alias) == []
    os.lseek(alias, 0, os.SEEK_SET)
    assert batch(alias) == [b".", b"..", b"first"]
    os.close(fd)
    os.close(alias)
    try:
        os.fstat(alias)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError("closed directory")
    os.unlink(top + "-old/first")
    os.rmdir(top + "-old")
    detached = os.open(top, flags)
    os.rmdir(top)
    assert os.fstat(detached).st_nlink == 0
    os.close(detached)


for path in sys.argv[1:]:
    check(path)
print("directory streams passed")
