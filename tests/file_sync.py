"""Synchronous opens retain immutable status bits through alias changes."""
import ctypes as c
import errno
import fcntl
import os

lib = c.CDLL(None, use_errno=True)
base = os.open("/tmp", os.O_PATH | os.O_DIRECTORY)
mask = os.O_SYNC | os.O_NONBLOCK | os.O_APPEND | os.O_ACCMODE
for n, bits in enumerate([os.O_DSYNC, os.O_SYNC, 0x100000]):
    expected = os.O_DSYNC if n == 0 else os.O_SYNC
    name = f"sync-{n}".encode()
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | bits, 0o600, dir_fd=base)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == expected | os.O_RDWR
    assert os.write(fd, b"prefix") == 6
    os.close(fd)
    fd = os.open(name, os.O_WRONLY | bits | os.O_APPEND, dir_fd=base)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == expected | os.O_WRONLY | os.O_APPEND
    alias = os.dup(fd)
    assert os.write(alias, b"-tail") == 5
    fcntl.fcntl(alias, fcntl.F_SETFL, os.O_NONBLOCK)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == expected | os.O_WRONLY | os.O_NONBLOCK
    os.close(alias)
    os.close(fd)
    how = (c.c_ulong * 3)(os.O_RDWR | os.O_CLOEXEC | bits, 0, 8)
    fd = lib.syscall(437, base, name, how, c.sizeof(how))
    assert fd >= 0 and not os.get_inheritable(fd), (fd, c.get_errno())
    assert os.read(fd, 12) == b"prefix-tail"
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == expected | os.O_RDWR
    os.close(fd)
    # O_RDONLY has no access-mode bits. Sync flags still survive
    # descriptor duplication, creation by openat2 and later F_SETFL.
    how[0] = bits
    for rd in (os.open(name, bits, dir_fd=base), lib.syscall(437, base, name, how, c.sizeof(how))):
        assert rd >= 0
        assert os.read(rd, 12) == b"prefix-tail"
        assert fcntl.fcntl(rd, fcntl.F_GETFL) & mask == expected
        alias = os.dup(rd)
        fcntl.fcntl(alias, fcntl.F_SETFL, os.O_NONBLOCK)
        assert fcntl.fcntl(rd, fcntl.F_GETFL) & mask == expected | os.O_NONBLOCK
        os.close(alias)
        os.close(rd)
    os.unlink(name, dir_fd=base)
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR | bits, 0o600, dir_fd=base)
    assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == expected | os.O_RDWR
    assert os.fstat(fd).st_nlink == 0
    os.close(fd)

os.symlink("where", "link", dir_fd=base)
try:
    os.open("link", os.O_WRONLY | os.O_DSYNC | os.O_NOFOLLOW, dir_fd=base)
except OSError as error:
    assert error.errno == errno.ELOOP
else:
    raise AssertionError("followed a link")
os.close(base)
print("sync status passed")
