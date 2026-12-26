"""A path-only handle names the old directory and file after replacements."""
import errno
import fcntl
import os
import sys
import termios


def check(path):
    os.mkdir(path)
    first = path + "/child"
    saved = path + "/saved"
    os.mkdir(first)
    with open(path + "/parent", "wb") as out:
        out.write(b"parent")
    with open(first + "/item", "wb") as out:
        out.write(b"first")
        os.fsync(out.fileno())
    for fd in (os.open(first, os.O_DIRECTORY), os.open(first + "/item", os.O_RDWR)):
        alias = os.dup(fd)
        fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND | os.O_NONBLOCK)
        assert not os.get_blocking(fd)
        fcntl.ioctl(fd, termios.FIONBIO, bytes(4))
        assert os.get_blocking(alias) and fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND
        os.close(alias)
        os.close(fd)
    directory = os.open(first, os.O_PATH | os.O_DIRECTORY)
    item = os.open("item", os.O_PATH, dir_fd=directory)
    value = os.fstat(item)
    os.symlink("item", first + "/link")
    link = os.open("link", os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
    assert os.fstat(link).st_size == 4
    os.rename(first, saved)
    os.mkdir(first)
    with open(first + "/item", "wb") as out:
        out.write(b"second")
    assert os.stat("item", dir_fd=directory).st_ino == value.st_ino
    assert os.stat(first + "/item").st_ino != value.st_ino
    assert os.stat("../parent", dir_fd=directory).st_size == 6
    os.unlink("item", dir_fd=directory)
    assert os.fstat(item).st_nlink == 0
    assert os.readlink("", dir_fd=link) == "item"
    for fd in (directory, item, link):
        try:
            os.read(fd, 1)
        except OSError as exc:
            assert exc.errno == errno.EBADF
        else:
            raise AssertionError("O_PATH allowed read")
        os.close(fd)


for name in sys.argv[1:]:
    check(name)
print("path handles passed")
