"""Borrow native path-only descriptors through relative and empty paths."""
import ctypes
import errno
import fcntl
import os
import tempfile
import threading


def error(number, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except OSError as exc:
        assert exc.errno == number, (fn, number, exc)
    else:
        raise AssertionError(fn)


libc = ctypes.CDLL(None, use_errno=True)


def empty_path(fd):
    # Linux x86-64 struct stat begins with st_dev and st_ino.
    buf = (ctypes.c_ulong * 18)()
    assert libc.fstatat(fd, b"", buf, 0x1000) == 0, ctypes.get_errno()
    expected = os.fstat(fd)
    assert buf[0:2] == [expected.st_dev, expected.st_ino]


def check(fd, value):
    for _ in range(6):
        f = os.open("file", os.O_RDONLY, dir_fd=fd)
        try:
            assert os.read(f, 2) == value
            assert os.fstat(f).st_ino == os.stat("file", dir_fd=fd).st_ino
            empty_path(f)
        finally:
            os.close(f)
        empty_path(fd)
        assert os.fstatvfs(fd).f_bsize == os.statvfs("/tmp").f_bsize
        assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH


flags = os.O_PATH | os.O_DIRECTORY
with tempfile.TemporaryDirectory(dir="/tmp") as top:
    a, b, old = (os.path.join(top, name) for name in ("a", "b", "old"))
    for d, label in ((a, b"A"), (b, b"B")):
        os.mkdir(d)
        with open(d + "/file", "wb") as f:
            f.write(label)
    first, second = os.open(a, flags), os.open(b, flags)
    check(first, b"A")
    os.rename(a, old)
    os.mkdir(a)
    check(first, b"A")
    copy = os.dup(first)
    # Both slots point to the same directory, but the FD flags differ.
    os.set_inheritable(copy, True)
    check(copy, b"A")
    assert os.get_inheritable(copy) and not os.get_inheritable(first)
    os.dup2(second, first, inheritable=False)
    check(first, b"B")
    check(copy, b"A")
    error(errno.EBADF, os.read, first, 1)
    error(errno.EBADF, os.lseek, copy, 0, os.SEEK_SET)

    pid = os.fork()
    if not pid:
        os.dup2(copy, first)
        check(first, b"A")
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    check(first, b"B")

    # A regular file, a directory on procfs and a detached directory
    # must not enter the private directory table.
    other = os.open(b + "/file", os.O_PATH)
    error(errno.ENOTDIR, os.stat, ".", dir_fd=other)
    empty_path(other)
    os.close(other)
    proc = os.open("/proc", flags)
    assert os.stat(".", dir_fd=proc).st_ino == os.fstat(proc).st_ino
    os.close(proc)
    detached = os.open(a, flags)
    os.rmdir(a)
    error(errno.ENOENT, os.open, "file", os.O_RDONLY, dir_fd=detached)
    os.close(detached)

    # A sibling can change the live slot without the reader doing a dup.
    ready = threading.Barrier(2, timeout=10)

    def swap():
        for slot in [copy, second] * 2:
            os.dup2(slot, first, inheritable=False)
            ready.wait()
            ready.wait()

    writer = threading.Thread(target=swap)
    writer.start()
    for label in [b"A", b"B"] * 2:
        ready.wait()
        check(first, label)
        ready.wait()
    writer.join()
    for fd in (first, second, copy):
        os.close(fd)
        error(errno.EBADF, os.stat, ".", dir_fd=fd)
print("directory descriptors passed")
