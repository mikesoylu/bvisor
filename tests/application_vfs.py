"""Exercise ordinary application filesystem calls inside the sandbox."""
import ctypes as c
import errno
import fcntl
import os
import stat
import struct

lib = c.CDLL(None, use_errno=True)
os.mkdir("/tmp/a")
os.chdir("/tmp/a")
anchor = os.open(".", os.O_PATH | os.O_DIRECTORY)
os.rename("/tmp/a", "/tmp/b")
name = b"data-\xff"
with open(name, "wb") as stream:
    stream.write(b"ordinary")
os.symlink(name, b"relative")
os.symlink(b"/tmp/b/" + name, b"absolute")
expected = os.stat(name, dir_fd=anchor)
assert expected == os.stat(b"/tmp/b/relative") == os.stat(b"absolute")
assert stat.S_ISLNK(os.lstat("relative").st_mode)
assert os.readlink(b"absolute") == b"/tmp/b/" + name
assert os.readlink(b"relative", dir_fd=anchor) == name
assert os.access(name, os.R_OK, dir_fd=anchor)
assert not os.access(name, os.X_OK)
assert os.access("relative", os.R_OK, follow_symlinks=False)
assert os.stat("../b").st_ino == os.fstat(anchor).st_ino
for path, flags, code in [
        (b"relative", os.O_NOFOLLOW, errno.ELOOP),
        (b"relative/", 0, errno.ENOTDIR),
        (name, os.O_DIRECTORY, errno.ENOTDIR),
        (b"absent", 0, errno.ENOENT),
        (b"", 0, errno.ENOENT)]:
    try:
        os.open(path, flags, dir_fd=anchor)
    except OSError as e:
        assert e.errno == code, e
    else:
        raise AssertionError((path, flags))

nofollow = os.open(name, os.O_RDONLY | os.O_NOFOLLOW)
assert fcntl.fcntl(nofollow, fcntl.F_GETFL) & os.O_NOFOLLOW
os.close(nofollow)
first = lib.syscall(257, anchor, name, 0, 0)
assert first >= 0 and os.get_inheritable(first)
second = os.open("relative", os.O_RDONLY | os.O_NONBLOCK)
assert not os.get_inheritable(second)
assert fcntl.fcntl(first, fcntl.F_GETFL) & os.O_NONBLOCK == 0
assert fcntl.fcntl(second, fcntl.F_GETFL) & os.O_NONBLOCK
assert os.read(first, 3) == os.read(second, 3) == b"ord"
assert os.read(os.dup(second), 5) == b"inary"
assert os.read(first, 5) == b"inary"
assert os.lseek(first, -3, os.SEEK_CUR) == 5
assert os.read(first, 3) == b"ary"
assert os.lseek(first, -2, os.SEEK_END) == 6
assert os.dup2(first, first) == first
assert lib.syscall(292, first, first, 0) == -1 and c.get_errno() == errno.EINVAL
assert lib.syscall(292, first, 50, 1) == -1 and c.get_errno() == errno.EINVAL
assert lib.syscall(292, first, 50, os.O_CLOEXEC) == 50
assert not os.get_inheritable(50) and os.read(50, 1) == b"r"
assert os.dup2(first, 50) == 50 and os.get_inheritable(50)
assert os.read(50, 1) == b"y" and os.read(first, 1) == b""
os.close(50)
assert lib.syscall(32, -1) == -1 and c.get_errno() == errno.EBADF
assert not os.get_inheritable(fcntl.fcntl(first, fcntl.F_DUPFD_CLOEXEC, 0))
assert fcntl.fcntl(first, fcntl.F_DUPFD, 60) >= 60
assert os.statvfs(".") == os.fstatvfs(anchor)
listing = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
assert name in {os.fsencode(s) for s in os.listdir(listing)}
assert os.statvfs(".") == os.fstatvfs(listing)
os.close(listing)
for _ in range(40):
    temp = os.dup(first)
    assert os.fstat(temp) == os.fstat(first)
    os.close(temp)
pin = os.open(b"relative", os.O_PATH | os.O_NOFOLLOW)
assert os.readlink(b"", dir_fd=pin) == name
os.unlink(name)
assert os.fstat(first).st_nlink == 0
buf = c.create_string_buffer(256)
for fd in [first, pin, anchor]:
    assert lib.syscall(262, fd, b"", buf, 0x1000) == 0, c.get_errno()
    assert struct.unpack_from("Q", buf, 8)[0] == os.fstat(fd).st_ino
    assert lib.syscall(332, fd, b"", 0x1000, 0x7ff, buf) == 0, c.get_errno()
    assert struct.unpack_from("Q", buf, 32)[0] == os.fstat(fd).st_ino
    assert lib.syscall(439, fd, b"", 0, 0x1000) == 0, c.get_errno()
assert lib.syscall(262, -1, b"", buf, 0x1000) == -1 and c.get_errno() == errno.EBADF
assert lib.syscall(262, -1, b"/tmp", buf, 0) == 0
assert lib.syscall(262, -100, None, buf, 0) == -1 and c.get_errno() == errno.EFAULT
assert lib.syscall(262, anchor, b"", None, 0x1000) == -1 and c.get_errno() == errno.EFAULT
assert lib.syscall(267, anchor, b"relative", buf, 2) == 2 and buf.raw[:2] == b"da"
os.chdir("/")
os.close(first)
with open("/tmp/b/new", "wb") as stream:
    stream.write(b"reused")
os.replace("/tmp/b/new", b"/tmp/b/" + name)
for _ in range(40):
    with open("/tmp/b/relative", "rb") as stream:
        assert stream.read() == b"reused"
        assert os.stat(b"relative", dir_fd=anchor).st_ino == os.fstat(stream.fileno()).st_ino
assert os.stat("/proc/self/exe").st_ino == os.stat(os.readlink("/proc/self/exe")).st_ino
assert b"bvisor" in open("/proc/version", "rb").read()
print("file semantics passed")
