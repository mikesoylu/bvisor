"""Check the application statfs view on paths, open files and proc aliases."""
import ctypes as c
import errno
import os
import sys
import tempfile
import threading

libc = c.CDLL(None, use_errno=True)


def read(path, expect=None):
    result = (c.c_ulong * 15)(*([123] * 15))
    if isinstance(path, int):
        n = libc.fstatfs(path, result)
    else:
        n = libc.statfs(os.fsencode(path), result)
    if expect is not None:
        assert n == -1 and c.get_errno() == expect, (path, n, c.get_errno())
        return
    assert n == 0, (path, c.get_errno())
    assert result[0] and result[1] and result[8]
    assert result[9] or not result[2]
    assert result[3] >= result[4] and result[2] >= result[3]
    assert result[7] == 0, path
    assert list(result[11:]) == [0, 0, 0, 0], path
    # Space and inode counts can change between calls.
    return [result[i] for i in (0, 1, 2, 8, 9, 10)]


read("", errno.ENOENT)
read(-1, errno.EBADF)
read("/tmp/no-such-statfs", errno.ENOENT)
read("/proc/self/fd/123456", errno.ENOENT)
with tempfile.TemporaryDirectory(dir="/tmp") as temp:
    previous = os.getcwd()
    child = os.path.join(temp, "dir")
    os.mkdir(child)
    os.chdir(child)
    try:
        tmpfs = read("/tmp")
        assert read(".") == read("..") == read("../dir") == tmpfs
        name = b"test-\xff"
        fd = os.open(name, os.O_CREAT | os.O_RDWR, 0o600)
        path = os.open(name, os.O_PATH)
        assert read(name) == read(fd) == read(path) == tmpfs
        os.unlink(name)
        assert read(fd) == read(path) == tmpfs
        for prefix in ("/proc/self", "/proc/thread-self"):
            assert read(prefix) == read("/proc")
            assert read(prefix + "/cwd") == tmpfs
            assert read(prefix + "/root") == read("/")
            assert read(prefix + "/exe") == read(sys.executable)
            assert read(prefix + "/fd/" + str(fd)) == tmpfs
            assert read(prefix + "/fd/" + str(path)) == tmpfs

        completed = []

        def check():
            for prefix in ("/proc/self", "/proc/thread-self"):
                assert read(prefix) == read("/proc")
                assert read(prefix + "/status") == read("/proc")
                assert read(prefix + "/fd/" + str(path)) == tmpfs
                assert read(prefix + "/cwd") == tmpfs
                assert read(prefix + "/root") == read("/")
                assert read(prefix + "/exe") == read(sys.executable)
            assert read(path) == tmpfs
            # close_range with UNSHARE leaves the leader's path open.
            # The calling thread now sees a different slot on procfs.
            assert libc.syscall(436, path, path, 2) == 0, c.get_errno()
            proc = os.open("/proc", os.O_PATH)
            if proc != path:
                os.dup2(proc, path)
                os.close(proc)
            assert read("/proc/thread-self/fd/" + str(path)) == read("/proc")
            leader = (c.c_ulong * 15)()
            assert libc.statfs(os.fsencode("/proc/self/fd/" + str(path)), leader) == 0
            assert leader[0] == tmpfs[0]
            os.close(path)
            completed.append(True)

        thread = threading.Thread(target=check)
        thread.start()
        thread.join()
        assert completed == [True]
        os.close(path)
        os.close(fd)
        read(fd, errno.EBADF)
        read("/proc/self/fd/" + str(fd), errno.ENOENT)
    finally:
        os.chdir(previous)
print("filesystem metadata passed")
