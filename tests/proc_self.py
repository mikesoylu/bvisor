"""The self and thread-self aliases use the correct private PID and file table."""
import ctypes as c
import errno
import os
import stat
import tempfile
import threading

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def key(value):
    return value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid, value.st_size


def check(path, value, follow=True):
    current = os.stat(path, follow_symlinks=follow)
    assert key(current) == key(value), (path, current, value)
    buf = c.create_string_buffer(256)
    assert lib.syscall(332, -100, os.fsencode(path), 0 if follow else 256, 0x7ff, buf) == 0, c.get_errno()
    assert int.from_bytes(buf[28:30], "little") == value.st_mode
    assert int.from_bytes(buf[32:40], "little") == value.st_ino
    assert int.from_bytes(buf[40:48], "little") == value.st_size


def verify(slot, leader, thread):
    for alias, target, opened in [("self", str(os.getpid()), leader),
                                  ("thread-self", f"{os.getpid()}/task/{threading.get_native_id()}", thread)]:
        name = "/proc/" + alias
        actual = "/proc/" + target
        assert os.readlink(name) == target
        small = c.create_string_buffer(2)
        assert lib.readlink(os.fsencode(name), small, 1) == 1
        assert small.raw == target[0].encode() + b"\0"
        assert stat.S_ISLNK(os.lstat(name).st_mode)
        check(name, os.stat(actual))
        for tail in ("/status", "/stat", "/maps", "/comm", "/fd", "/fdinfo", f"/fdinfo/{slot}"):
            check(name + tail, os.stat(actual + tail))
        for tail in ("/cwd", "/root", "/exe", f"/fd/{slot}"):
            link = os.lstat(actual + tail)
            assert stat.S_ISLNK(link.st_mode)
            check(name + tail, link, False)
            check(name + tail, opened if tail.startswith("/fd/") else os.stat(actual + tail))


with tempfile.TemporaryDirectory(dir="/tmp") as root:
    file = root + "/held"
    with open(file, "wb") as stream:
        stream.write(b"original")
    fd = os.open(file, os.O_PATH)
    leader = os.fstat(fd)
    os.unlink(file)
    for _ in range(7):
        verify(fd, leader, leader)
    done = []

    def worker():
        verify(fd, leader, leader)
        assert lib.syscall(436, fd, fd, 2) == 0, c.get_errno()
        private = os.open(root, os.O_DIRECTORY)
        if private != fd:
            os.dup2(private, fd)
            os.close(private)
        verify(fd, leader, os.fstat(fd))
        os.close(fd)
        done.append(True)

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert done == [True]
    verify(fd, leader, leader)
    os.close(fd)
    for alias in ("self", "thread-self"):
        try:
            os.stat(f"/proc/{alias}/fd/{fd}")
        except OSError as exc:
            assert exc.errno == errno.ENOENT, exc
        else:
            raise AssertionError("closed file descriptor")
print("self metadata passed")
