"""Anonymous file creation and no-follow directory opens in private tmpfs."""
import ctypes
import errno
import fcntl
import os
import stat
import tempfile

lib = ctypes.CDLL(None, use_errno=True)
DIRECTORY = os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC


def scoped(base, path, flags, mode, resolve):
    how = (ctypes.c_uint64 * 4)(flags, mode, resolve, 0)
    return lib.syscall(437, base, path, how, ctypes.sizeof(how))


with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    base = os.open(tmp, DIRECTORY)
    assert not os.get_inheritable(base)
    assert fcntl.fcntl(base, fcntl.F_GETFL) & os.O_NOFOLLOW
    name = b"sub-\xfe"
    os.mkdir(name, dir_fd=base)
    os.symlink(name, b"alias", dir_fd=base)
    os.umask(0o027)
    path = scoped(base, name, DIRECTORY | os.O_NONBLOCK, 0, 8)
    assert path >= 0, ctypes.get_errno()
    assert fcntl.fcntl(path, fcntl.F_GETFL) & os.O_NONBLOCK
    assert os.fstat(path) == os.stat(name, dir_fd=base)
    assert scoped(base, b"alias", DIRECTORY, 0, 8) == -1 and ctypes.get_errno() == errno.ENOTDIR
    assert scoped(base, b"../", DIRECTORY, 0, 8) == -1 and ctypes.get_errno() == errno.EXDEV
    # O_NOFOLLOW is retained even without O_DIRECTORY, including
    # synchronous reads through the old and scoped interfaces.
    for flags in (os.O_NOFOLLOW, os.O_NOFOLLOW | os.O_SYNC, os.O_NOFOLLOW | os.O_DSYNC | os.O_NONBLOCK):
        normal = os.open(name, flags, dir_fd=base)
        resolved = scoped(base, name, flags, 0, 8)
        assert resolved >= 0, ctypes.get_errno()
        for fd in (normal, resolved):
            assert fcntl.fcntl(fd, fcntl.F_GETFL) & ~0x8000 == flags
            assert os.fstat(fd).st_ino == os.fstat(path).st_ino
            os.close(fd)
        assert scoped(base, b"alias", flags, 0, 8) == -1 and ctypes.get_errno() == errno.ELOOP
    os.rename(name, "renamed", src_dir_fd=base, dst_dir_fd=base)
    for mode in (os.O_WRONLY, os.O_RDWR):
        for extra in (0, os.O_NOFOLLOW | os.O_NONBLOCK, os.O_EXCL, os.O_APPEND):
            flags = os.O_TMPFILE | mode | extra
            f = os.open(b".", flags, 0o666, dir_fd=path)
            assert not os.get_inheritable(f)
            st = os.fstat(f)
            assert st.st_nlink == 0 and st.st_size == 0 and stat.S_ISREG(st.st_mode)
            assert stat.S_IMODE(st.st_mode) == 0o640
            assert st.st_dev == os.fstat(path).st_dev and not os.listdir(path)
            assert fcntl.fcntl(f, fcntl.F_GETFL) & ~0x8000 == flags & ~os.O_EXCL
            assert os.write(f, b"data") == 4
            if mode == os.O_RDWR:
                assert os.pread(f, 4, 0) == b"data"
            other = os.dup(f)
            os.close(f)
            assert os.fstat(other).st_size == 4
            os.close(other)
    opened = scoped(base, b"/renamed", os.O_TMPFILE | os.O_RDWR, 0o666, 16)
    assert opened >= 0 and os.get_inheritable(opened), ctypes.get_errno()
    assert os.fstat(opened).st_nlink == 0 and os.listdir(path) == []
    os.close(opened)
    for flags in (os.O_TMPFILE, os.O_TMPFILE | os.O_RDWR | os.O_CREAT):
        assert scoped(path, b".", flags, 0o600, 0) == -1 and ctypes.get_errno() == errno.EINVAL
    os.close(path)
    os.close(base)
print("directory handles passed")
