"""Descriptor-only metadata changes follow a file through unlink and replacement."""
import ctypes
import errno
import fcntl
import os
import stat
import tempfile

libc = ctypes.CDLL(None, use_errno=True)
EMPTY = 0x1000
QUERY = 1027


def change(nr, fd, *args, error=0):
    n = libc.syscall(nr, fd, b"", *args, EMPTY)
    assert n == (-1 if error else 0), (nr, n, ctypes.get_errno())
    if error:
        assert ctypes.get_errno() == error, (nr, error, ctypes.get_errno())


def denied(fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == errno.EBADF, (fn, exc)
    else:
        raise AssertionError(fn)


def mode(fd):
    return stat.S_IMODE(os.fstat(fd).st_mode)


with tempfile.TemporaryDirectory(dir="/tmp") as root:
    name = root + "/file"
    with open(name, "wb") as out:
        out.write(b"initial")
    regular = os.open(name, os.O_RDONLY)
    path = os.open(name, os.O_PATH)
    # A mutation, without any preceding metadata read, imports this slot.
    change(452, path, 0o641)
    assert mode(regular) == mode(path) == 0o641
    alias = os.dup(path)
    other = os.open(name, os.O_PATH)
    assert fcntl.fcntl(path, QUERY, path) == 1
    assert fcntl.fcntl(path, QUERY, alias) == 1
    assert fcntl.fcntl(path, QUERY, other) == 0
    # Comparing slots need not import the other open description.
    assert os.fstat(other).st_ino == os.fstat(path).st_ino
    assert fcntl.fcntl(path, QUERY, regular) == 0
    os.close(other)
    denied(fcntl.fcntl, path, QUERY, other)
    os.unlink(name)
    replaced = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    assert os.fstat(path).st_nlink == 0
    for slot in (path, alias):
        change(452, slot, 0o640)
        change(260, slot, os.getuid(), os.getgid())
        times = (ctypes.c_long * 4)(100, 123, 101, 456)
        change(280, slot, times)
        assert mode(slot) == mode(regular) == 0o640
        assert os.fstat(regular).st_mtime_ns == 101000000456
        assert mode(replaced) == 0o600
        assert fcntl.fcntl(slot, fcntl.F_GETFL) & os.O_PATH
        denied(os.read, slot, 1)
        denied(os.pread, slot, 1, 0)
        denied(os.write, slot, b"x")
        denied(os.fchmod, slot, 0o777)
        denied(os.ftruncate, slot, 0)
    assert os.read(regular, 8) == b"initial"
    pid = os.fork()
    if pid == 0:
        os.dup2(replaced, path)
        change(452, path, 0o620)
        change(452, alias, 0o644)
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert mode(replaced) == 0o620
    assert mode(path) == mode(alias) == mode(regular) == 0o644
    os.dup2(replaced, path)
    change(452, path, 0o600)
    assert mode(replaced) == 0o600 and mode(alias) == 0o644
    os.close(path)
    change(452, path, 0o777, error=errno.EBADF)
    for fd in (alias, regular, replaced):
        os.close(fd)

    cwd = os.open(".", os.O_DIRECTORY)
    try:
        os.chdir(root)
        change(452, -100, 0o750)
        assert stat.S_IMODE(os.stat(root).st_mode) == 0o750
    finally:
        os.fchdir(cwd)
        os.close(cwd)

    # An already detached file stays temporary.
    late = os.open(name, os.O_PATH)
    os.unlink(name)
    assert os.fstat(late).st_nlink == 0
    change(452, late, 0o640)
    os.close(late)
    os.symlink("gone", name)
    link = os.open(name, os.O_PATH | os.O_NOFOLLOW)
    assert os.readlink("", dir_fd=link) == "gone"
    assert stat.S_ISLNK(os.fstat(link).st_mode)
    dup = os.dup(link)
    assert fcntl.fcntl(link, QUERY, dup) == 1
    os.unlink(name)
    os.symlink("new", name)
    new = os.open(name, os.O_PATH | os.O_NOFOLLOW)
    assert fcntl.fcntl(link, QUERY, new) == 0
    assert os.readlink("", dir_fd=new) == "new"
    assert os.fstat(dup).st_nlink == 0
    pid = os.fork()
    if pid == 0:
        os.dup2(new, link)
        assert os.readlink("", dir_fd=link) == "new"
        assert os.readlink("", dir_fd=dup) == "gone"
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    for fd in (link, dup):
        assert os.readlink("", dir_fd=fd) == "gone"
        denied(os.read, fd, 1)
        denied(os.write, fd, b"x")
        os.close(fd)
    os.close(new)

print("path descriptors passed")
