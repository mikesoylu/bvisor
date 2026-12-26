"""Check write opens and name changes with ordinary and O_PATH directory handles."""
import ctypes as c
import errno
import fcntl
import os
import stat
import threading

lib = c.CDLL(None, use_errno=True)


def refused(codes, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except OSError as exc:
        assert exc.errno in codes, exc
    else:
        raise AssertionError((fn, args))


os.umask(0o027)
os.chdir("/tmp")


def directory_mode(name, mask):
    os.mkdir(name, 0o777)
    assert stat.S_IMODE(os.stat(name).st_mode) == 0o777 ^ mask
    os.rmdir(name)


assert os.umask(0o1027) == 0o027
directory_mode("initial", 0o027)
directory_mode("reuse", 0o027)
seen = []


def set_mask(private):
    if private:
        assert lib.syscall(272, 0x200) == 0, c.get_errno()
    old = os.umask(0o077)
    directory_mode("private" if private else "shared", 0o077)
    seen.append(old)


for private in (True, False):
    thread = threading.Thread(target=set_mask, args=(private,))
    thread.start()
    thread.join()
    directory_mode("after", 0o027 if private else 0o077)
assert seen == [0o027, 0o027]
assert os.umask(0o027) == 0o077
child = os.fork()
if not child:
    assert os.umask(0o022) == 0o027
    directory_mode("fork", 0o022)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
directory_mode("parent", 0o027)

# Simultaneous writers can leave their syscall stops in either order.
barrier = threading.Barrier(2)
def writer(value):
    for _ in range(12):
        barrier.wait(2)
        os.umask(value)


threads = [threading.Thread(target=writer, args=(mask,)) for mask in (0o003, 0o070)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
os.mkdir("raced")
winner = os.umask(0o027)
assert winner in (0o003, 0o070)
assert stat.S_IMODE(os.stat("raced").st_mode) == 0o777 ^ winner
os.rmdir("raced")
os.mkdir("a")
os.mkdir("b")
assert stat.S_IMODE(os.stat("a").st_mode) == 0o750
src = os.open("a", os.O_PATH | os.O_DIRECTORY)
dst = os.open("b", os.O_RDONLY | os.O_DIRECTORY)
def scoped(base, path, flags, mode, scope):
    how = (c.c_ulong * 4)(flags, mode, scope, 0)
    return lib.syscall(437, base, path, how, c.sizeof(how))


write = os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC
created = scoped(src, b"/scoped", write, 0o666, 16)
assert created >= 0, c.get_errno()
assert not os.get_inheritable(created)
os.write(created, b"scoped")
os.close(created)
assert open("a/scoped", "rb").read() == b"scoped"
assert scoped(src, b"../b/other", write, 0o600, 8) == -1 and c.get_errno() == errno.EXDEV
assert scoped(src, b"/other", write, 0o600, 8) == -1 and c.get_errno() == errno.EXDEV
assert scoped(src, b"other", write, 0o600, 24) == -1 and c.get_errno() == errno.EINVAL
assert scoped(src, b"other", write, 0o17777, 0) == -1 and c.get_errno() == errno.EINVAL
assert os.listdir("a") == ["scoped"] and not os.listdir("b")
os.unlink("a/scoped")
os.rename("a", "new")
os.symlink("/tmp/new", "/tmp/a")
name = b"raw-\xff"
fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o667, dir_fd=src)
assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o640
assert os.write(fd, b"keep") == 4
assert fcntl.fcntl(fd, fcntl.F_GETFD) == fcntl.FD_CLOEXEC
alias = os.dup(fd)
os.set_inheritable(alias, True)
assert not os.get_inheritable(fd)
assert fcntl.fcntl(alias, fcntl.F_GETFD) == 0
again = os.open(name, os.O_RDONLY, dir_fd=src)
assert fcntl.fcntl(fd, 1027, alias) == 1 and fcntl.fcntl(fd, 1027, again) == 0
assert fcntl.fcntl(fd, 1028) == 1 and fcntl.fcntl(again, 1028) == 0
os.close(alias)
refused([errno.EBADF], fcntl.fcntl, fd, 1027, alias)
assert os.dup2(again, alias) == alias and fcntl.fcntl(fd, 1027, alias) == 0
os.close(alias)
os.close(again)
for _ in range(3):
    refused([errno.EEXIST], os.open, name, os.O_CREAT | os.O_EXCL, dir_fd=src)
os.link(name, b"alias", src_dir_fd=src, dst_dir_fd=dst, follow_symlinks=False)
assert os.fstat(fd).st_nlink == 2
os.rename(name, b"moved", src_dir_fd=src, dst_dir_fd=dst)
os.symlink(b"../b/moved", name, dir_fd=src)
assert os.readlink(name, dir_fd=src) == b"../b/moved"
via = os.open(b"/tmp/a/" + name, os.O_CREAT | os.O_WRONLY | os.O_APPEND)
assert fcntl.fcntl(via, fcntl.F_GETFL) & (os.O_APPEND | os.O_NONBLOCK) == os.O_APPEND
os.write(via, b"more")
os.close(via)
assert os.pread(fd, 16, 0) == b"keepmore"
with open("b/moved", "r+b") as again:
    assert not os.get_inheritable(again.fileno())
    assert again.read() == b"keepmore"
    again.write(b"!")
assert os.pread(fd, 16, 0) == b"keepmore!"
fd2 = lib.syscall(85, b"b/other", 0o644)
assert fd2 >= 0, c.get_errno()
assert os.get_inheritable(fd2)
os.write(fd2, b"next")
assert lib.syscall(316, dst, b"other", dst, b"moved", 1) == -1 and c.get_errno() == errno.EEXIST
assert lib.syscall(316, dst, b"other", dst, b"moved", 2) == 0, c.get_errno()
assert os.stat("b/moved").st_ino == os.fstat(fd2).st_ino
os.close(fd2)
with open("b/alias", "wb") as again:
    assert os.fstat(fd).st_size == 0
    again.write(b"short")
for path in (b"alias", b"other", b"moved"):
    os.unlink(path, dir_fd=dst)
assert os.fstat(fd).st_nlink == 0 and os.pread(fd, 16, 0) == b"short"
os.close(fd)
os.unlink(name, dir_fd=src)
os.unlink("a")
os.rmdir("new")
os.rmdir("b")
os.close(src)
os.close(dst)

# A character device in a distinct child mount is an existing leaf.
with open("/dev/null", "wb") as sink:
    assert sink.write(b"ok") == 2
refused([errno.EEXIST], os.open, "/dev/null", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
readonly = (errno.EROFS, errno.EACCES, errno.EPERM)
refused(readonly, os.mkdir, "/ro/d")
refused(readonly, os.open, "/ro/input", os.O_TRUNC | os.O_WRONLY)
refused(readonly, os.open, "/ro/new", os.O_CREAT | os.O_WRONLY)
refused(readonly, os.unlink, "/ro/input")
assert open("/ro/input", "rb").read() == b"original"
with open("/rw/data", "xb") as stream:
    stream.write(b"persist")
os.replace("/rw/data", "/rw/output")
print("file changes passed")
