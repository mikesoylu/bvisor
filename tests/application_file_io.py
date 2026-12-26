"""Verify the working directory and volatile file operations through aliases."""
import ctypes as c
import errno
import fcntl
import os
import resource
import signal

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def call(nr, *args, expected=0, error=0):
    result = lib.syscall(nr, *args)
    assert result == (-1 if error else expected), (nr, result, c.get_errno())
    if error:
        assert c.get_errno() == error, (nr, c.get_errno(), error)


# Cache hints use the live description, even on a read-only bind.
reader = os.open("/bin/sh", os.O_RDONLY)
alias = os.dup(reader)
pipe, writer = os.pipe()
directory = os.open("/tmp", os.O_DIRECTORY)
for fd in (reader, alias):
    for advice in range(6):
        call(221, fd, c.c_long(0), c.c_long(4096), c.c_ulong((1 << 32) + advice))
    call(187, fd, c.c_long(0), c.c_long(8192))
    call(187, fd, c.c_long(0), c.c_long(-1), error=errno.EINVAL)
    call(221, fd, 0, 0, 6, error=errno.EINVAL)
    assert os.lseek(fd, 0, 1) == 0
call(187, directory, 0, 1, error=errno.EINVAL)
call(221, directory, 0, 1, 0)
call(187, pipe, 0, 1, error=errno.EINVAL)
call(187, writer, 0, 1, error=errno.EBADF)
os.dup2(pipe, alias)
for fd in (writer, pipe, alias):
    call(221, fd, 0, 1, 0, error=errno.ESPIPE)
    call(221, fd, 0, 1, 6, error=errno.ESPIPE)
os.close(writer)
assert os.read(alias, 1) == b""
for fd in (pipe, alias, directory, reader):
    os.close(fd)
    call(187, fd, 0, 1, error=errno.EBADF)
    call(221, fd, 0, 1, 0, error=errno.EBADF)

os.chdir("/tmp")
os.mkdir("outer")
base = os.open(".", os.O_DIRECTORY | os.O_PATH)
os.chdir("outer")
raw = b"renamed-\xff (deleted)"
os.rename("outer", raw, src_dir_fd=base, dst_dir_fd=base)
assert os.getcwdb() == b"/tmp/" + raw
buf = c.create_string_buffer(128)
length = len(os.getcwdb()) + 1
call(79, buf, length - 1, error=errno.ERANGE)
call(79, buf, length, expected=length)
assert buf.value == os.getcwdb()
call(79, buf, c.c_ulong(1 << 32), expected=length)
call(79, None, 128, error=errno.EFAULT)
os.rmdir(raw, dir_fd=base)
call(79, buf, 128, error=errno.ENOENT)
os.fchdir(base)
assert os.getcwd() == "/tmp"
os.close(base)

disk = os.open("data", os.O_CREAT | os.O_RDWR, 0o600)
mem = os.memfd_create("data", os.MFD_ALLOW_SEALING)
for fd in [disk, mem]:
    alias = os.dup(fd)
    assert os.write(fd, b"a" * 4096) == 4096
    os.fsync(alias)
    os.fdatasync(fd)
    call(277, fd, c.c_long(0), c.c_long(4096), 7)
    call(277, fd, c.c_long(-1), c.c_long(1), 0, error=errno.EINVAL)
    call(277, fd, c.c_long((1 << 63) - 1), c.c_long(1), 0, error=errno.EINVAL)
    call(277, fd, c.c_long(0), c.c_long(0), 8, error=errno.EINVAL)
    for advice in range(6):
        call(221, fd, c.c_long(0), c.c_long(0), advice)
    call(221, fd, c.c_long(0), c.c_long(-1), 0, error=errno.EINVAL)
    call(221, fd, c.c_long(0), c.c_long(0), 6, error=errno.EINVAL)
    call(187, fd, 0, 64)
    call(187, fd, 0, c.c_long(-1), error=errno.EINVAL)
    call(285, fd, 3, c.c_long(8), c.c_long(32))
    assert os.pread(alias, 41, 0) == b"a" * 8 + bytes(32) + b"a"
    # A reservation via an alias leaves data and the offset untouched.
    call(285, alias, 1, c.c_long(4096), c.c_long(65536))
    assert os.fstat(fd).st_size == 4096
    call(285, fd, 0, c.c_long(4096), c.c_long(65536))
    assert os.fstat(alias).st_size == 69632
    assert os.lseek(fd, 0, 1) == 4096 and os.pread(alias, 3, 4095) == b"a" + bytes(2)
    call(285, fd, 1, c.c_long(123), c.c_long(65537))
    assert os.fstat(alias).st_size == 69632
    call(285, fd, 0, c.c_long(1), c.c_long(0), error=errno.EINVAL)
    call(285, fd, 0, c.c_long(-1), c.c_long(1), error=errno.EINVAL)
    call(285, fd, 2, c.c_long(0), c.c_long(8192), error=errno.EOPNOTSUPP)
    os.ftruncate(alias, 9)
    assert os.fstat(fd).st_size == 9 and os.lseek(fd, 0, os.SEEK_CUR) == 4096
    os.ftruncate(alias, 123)
    assert os.fstat(fd).st_size == 123 and os.pread(alias, 114, 9) == bytes(114)
    os.close(alias)

os.symlink("data", "link")
os.truncate("link", 5)
assert os.fstat(disk).st_size == 5
os.truncate("data", 3)
assert os.pread(disk, 8, 0) == b"aaa"
fcntl.fcntl(mem, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK)
call(77, mem, 1, error=errno.EPERM)
fcntl.fcntl(mem, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW)
call(285, mem, 0, c.c_long(123), c.c_long(1), error=errno.EPERM)
reader = os.open("data", os.O_RDONLY)
call(285, reader, 0, c.c_long(0), c.c_long(32), error=errno.EBADF)
os.close(reader)
path = os.open("link", os.O_PATH)
for nr in (74, 75, 77, 187, 221, 277):
    call(nr, path, 0, 0, 0, error=errno.EBADF)
call(89, b"data", buf, 128, error=errno.EINVAL)
call(267, -100, b"data", buf, 128, error=errno.EINVAL)
call(267, path, b"", buf, 128, error=errno.ENOENT)
writer = os.open("data", os.O_WRONLY)
call(187, writer, 0, 1, error=errno.EBADF)
signals = []
signal.signal(signal.SIGXFSZ, lambda n, _: signals.append(n))
resource.setrlimit(resource.RLIMIT_FSIZE, (32, 32))
call(77, disk, 64, error=errno.EFBIG)
assert signals == [signal.SIGXFSZ] and os.fstat(disk).st_size == 3
for mode in (0, 1):
    signals.clear()
    call(285, disk, mode, c.c_long(8), c.c_long(32), error=errno.EFBIG)
    assert signals == [signal.SIGXFSZ] and os.fstat(disk).st_size == 3
for fd in [path, writer, mem, disk]:
    os.close(fd)
print("volatile I/O passed")
