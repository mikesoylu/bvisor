"""Anonymous files created on a disposable root and on a separate volume."""
import ctypes
import fcntl
import os
import stat
import sys

lib = ctypes.CDLL(None, use_errno=True)
os.umask(0o027)
os.mkdir("/upper")
opened = 0
for path in ("/lower", "/upper", *sys.argv[1:]):
    base = os.open(path, os.O_PATH | os.O_DIRECTORY)
    for flags in (os.O_RDWR, os.O_WRONLY | os.O_EXCL, os.O_RDWR | os.O_APPEND, os.O_RDWR | os.O_DSYNC):
        bits = flags | os.O_CLOEXEC | os.O_TMPFILE
        for how in (False, True):
            if how:
                spec = (ctypes.c_uint64 * 3)(bits, 0o666, 8)
                fd = lib.syscall(437, base, b".", spec, ctypes.sizeof(spec))
                assert fd >= 0, (path, flags, ctypes.get_errno())
            else:
                fd = os.open(".", bits, 0o666, dir_fd=base)
            assert not os.get_inheritable(fd)
            st = os.fstat(fd)
            assert stat.S_ISREG(st.st_mode) and st.st_nlink == 0 and st.st_size == 0
            assert stat.S_IMODE(st.st_mode) == 0o640, oct(st.st_mode)
            mask = os.O_TMPFILE | os.O_ACCMODE | os.O_APPEND | os.O_DSYNC
            assert fcntl.fcntl(fd, fcntl.F_GETFL) & mask == bits & mask
            alias = os.dup(fd)
            assert os.write(fd, b"abcd") == 4
            os.close(fd)
            assert os.lseek(alias, 0, 1) == 4
            if flags & os.O_RDWR:
                assert os.pread(alias, 8, 0) == b"abcd"
            os.close(alias)
            assert not os.listdir(path)
            opened += 1
    os.close(base)
print("anonymous files", opened)
