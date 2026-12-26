"""Exercise file metadata by path and by handle, even across renames."""
import ctypes as c
import errno
import os
import stat

libc = c.CDLL(None, use_errno=True)


def call(nr, *args, error=0):
    ret = libc.syscall(nr, *args)
    assert ret == (-1 if error else 0), (nr, ret, c.get_errno())
    if error:
        assert c.get_errno() == error, (nr, c.get_errno(), error)


def mode(path, **kw):
    return stat.S_IMODE(os.stat(path, **kw).st_mode)


os.chdir("/tmp")
os.umask(0o027)
os.mkdir("meta")
root = os.open("meta", os.O_DIRECTORY | os.O_PATH)
os.rename("meta", "renamed")
name = b"raw-\xff"
fd = os.open(name, os.O_CREAT | os.O_RDWR, 0o666, dir_fd=root)
pin = os.open(name, os.O_PATH, dir_fd=root)
assert mode(pin) == 0o640
call(268, root, name, 0o604)
assert mode(fd) == 0o604
call(452, pin, b"", 0o620, 0x1000)
assert mode(fd) == 0o620
call(452, pin, b"", 0o777, 0x2000, error=errno.EINVAL)
call(91, pin, 0o777, error=errno.EBADF)
call(93, pin, 0, 0, error=errno.EBADF)
assert mode(fd) == 0o620
call(260, root, name, os.getuid(), os.getgid(), 0)
call(260, pin, b"", -1, -1, 0x1000)
assert os.fstat(fd).st_uid == os.getuid()
os.symlink(name, "sym", dir_fd=root)
call(90, b"renamed/sym", 0o640)
assert mode(fd) == 0o640
call(94, b"renamed/sym", -1, -1)
pair = (c.c_long * 2)(98, 99)
call(132, b"renamed/sym", pair)
assert os.fstat(fd).st_mtime_ns == 99_000_000_000
times = (c.c_long * 4)(100, 500, 101, 999999)
call(235, b"renamed/sym", times)
assert os.fstat(fd).st_mtime_ns == 101_999_999_000
call(261, root, b"sym", times)
assert os.fstat(fd).st_atime_ns == 100_000_500_000
times[3] = 1000000
call(261, root, b"sym", times, error=errno.EINVAL)
times[3] = 1000000000
call(280, root, name, times, 0, error=errno.EINVAL)
times[3] = 7654321
call(280, root, b"sym", times, 256)
assert os.stat("sym", follow_symlinks=False, dir_fd=root).st_mtime_ns == 101_007_654_321
assert os.fstat(fd).st_mtime_ns == 101_999_999_000
times[1] = times[3] = (1 << 30) - 2
call(280, -1, b"missing", times, 0)
times[3] = 1234567
call(280, pin, b"", times, 0x1000)
assert os.fstat(fd).st_atime_ns == 100_000_500_000
assert os.fstat(fd).st_mtime_ns == 101_001_234_567
os.unlink(name, dir_fd=root)
os.mknod(name, stat.S_IFREG | 0o666, dir_fd=root)
os.mkfifo("fifo", 0o666, dir_fd=root)
assert mode(name, dir_fd=root) == 0o640
assert stat.S_ISFIFO(os.stat("fifo", dir_fd=root).st_mode)
assert mode("fifo", dir_fd=root) == 0o640
os.fchmod(fd, 0o600)
os.fchown(fd, -1, -1)
os.utime(fd, ns=(123, 5678))
assert mode(fd) == 0o600 and os.fstat(fd).st_mtime_ns == 5678
assert mode(name, dir_fd=root) == 0o640
for fn, args in [(os.chmod, (0o777,)), (os.chown, (-1, -1)), (os.utime, ())]:
    try:
        fn("/ro/input", *args)
    except OSError as exc:
        assert exc.errno in (errno.EROFS, errno.EPERM, errno.EACCES), exc
    else:
        raise AssertionError(fn)
for item in (root, fd, pin):
    os.close(item)
print("file metadata passed")
