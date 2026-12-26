"""Anonymous file identity, raw names, inherited offsets and shared seals."""
import ctypes
import errno
import fcntl
import mmap
import os

NOEXEC_SEAL = 8
SEAL_EXEC = 32
lib = ctypes.CDLL(None, use_errno=True)


def error(code, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == code, (fn, exc.errno, code)
    else:
        raise AssertionError(fn)


for bits in (0, 1, 2, 3):
    for name in (b"", b"raw-\xff", b"long" + b"x" * 245):
        fd = os.memfd_create(name, NOEXEC_SEAL | bits)
        st = os.fstat(fd)
        assert not st.st_mode & 0o111 and st.st_nlink == 0 and st.st_size == 0
        assert (st.st_uid, st.st_gid) == (os.geteuid(), os.getegid())
        assert os.readlink(f"/proc/self/fd/{fd}".encode()) == b"/memfd:" + name + b" (deleted)"
        assert os.get_inheritable(fd) == (bits & 1 == 0)
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == SEAL_EXEC
        alias = fcntl.fcntl(fd, fcntl.F_DUPFD, 64)
        assert os.write(alias, b"x" * 4096) == 4096
        assert os.lseek(fd, 0, 1) == 4096
        assert fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW) == 0
        error(errno.EPERM, os.ftruncate, alias, 4097)
        with mmap.mmap(fd, 4096) as view:
            error(errno.EBUSY, fcntl.fcntl, alias, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
            view[0] = 121
        assert fcntl.fcntl(alias, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE) == 0
        os.close(alias)
        error(errno.EPERM, os.pwrite, fd, b"z", 1)
        assert os.pread(fd, 2, 0) == b"yx"
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == SEAL_EXEC | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        os.close(fd)

assert lib.syscall(319, None, NOEXEC_SEAL) == -1 and ctypes.get_errno() == errno.EFAULT
error(errno.EINVAL, os.memfd_create, b"x" * 250, NOEXEC_SEAL)
fd = os.memfd_create("default", os.MFD_ALLOW_SEALING)
assert fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL) == 0
error(errno.EPERM, fcntl.fcntl, fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK)
os.close(fd)
print("memory files passed")
