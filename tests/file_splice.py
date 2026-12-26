"""Private file offsets, short splice, faulted copyout and pipe lifetime."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import signal

lib = c.CDLL(None, use_errno=True)
lib.splice.restype = c.c_long


def fails(expected, *args, **kwargs):
    try:
        os.splice(*args, **kwargs)
    except OSError as ex:
        assert ex.errno == expected, (ex, expected)
    else:
        raise AssertionError(expected)


for fd in (os.memfd_create("splice", os.MFD_ALLOW_SEALING),
           os.open("/tmp/splice", os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)):
    other = os.dup(fd)
    data = bytes(range(256)) * 32
    assert os.pwrite(fd, data, 0) == len(data)
    src, out = os.pipe()
    for i in range(16):
        flags = i & 7
        pos = os.lseek(fd, 32 + i, 0)
        assert os.splice(other, out, 127, flags=flags) == 127
        assert os.read(src, 127) == data[pos:pos + 127]
        assert os.lseek(fd, 0, 1) == pos + 127
        assert os.splice(fd, out, 97, offset_src=9, flags=flags) == 97
        assert os.lseek(other, 0, 1) == pos + 127
        assert os.splice(src, fd, 65536, offset_dst=8192, flags=flags) == 97
        assert os.pread(other, 97, 8192) == data[9:106]
        assert os.lseek(other, 0, 1) == pos + 127
        os.lseek(fd, 8192, 0)
        os.write(out, b"ab")
        assert os.splice(src, other, 17, flags=flags) == 2
        assert os.lseek(fd, 0, 1) == 8194
        assert os.pread(fd, 2, 8192) == b"ab"
    fails(errno.ESPIPE, fd, out, 1, offset_dst=0)
    fails(errno.ESPIPE, src, fd, 1, offset_src=0)
    fails(errno.EAGAIN, src, fd, 1, flags=2)
    # On successful copies Linux stores the new offset last. Failed
    # copyout must leave exactly one copy in the destination.
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as area:
        area[:8] = (11).to_bytes(8, "little")
        ptr = c.c_void_p(c.addressof(c.c_char.from_buffer(area)))
        assert lib.mprotect(ptr, 4096, 1) == 0
        assert lib.splice(fd, ptr, out, None, 21, 2) == -1 and c.get_errno() == errno.EFAULT
        assert os.read(src, 42) == data[11:32]
        os.write(out, b"done")
        assert lib.splice(src, None, fd, ptr, 4, 2) == -1 and c.get_errno() == errno.EFAULT
        assert os.pread(fd, 4, 11) == b"done"
        fails(errno.EAGAIN, src, fd, 4, flags=2)
        assert lib.mprotect(ptr, 4096, 3) == 0
        assert lib.splice(fd, ptr, out, None, 8, 0) == 8
        assert int.from_bytes(area[:8], "little") == 19
        assert lib.splice(src, None, fd, ptr, 3, 0) == 3
        assert int.from_bytes(area[:8], "little") == 22
        assert len(os.read(src, 16)) == 5
        area[:8] = (1 << 20).to_bytes(8, "little")
        assert lib.splice(fd, ptr, out, None, 8, 0) == 0
        assert int.from_bytes(area[:8], "little") == 1 << 20
    os.write(out, b"sealed")
    fcntl.fcntl(other, fcntl.F_SETFL, os.O_APPEND)
    fails(errno.EINVAL, src, fd, 6)
    fcntl.fcntl(other, fcntl.F_SETFL, 0)
    if os.fstat(fd).st_nlink == 0:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE)
        fails(errno.EPERM, src, other, 6)
    assert os.read(src, 6) == b"sealed"
    os.close(src)
    fails(errno.EPIPE, fd, out, 1, offset_src=0)
    os.close(out)
    os.close(other)
    os.close(fd)

# A bounded file-size limit must signal the caller and preserve the input.
r, w = os.pipe()
os.write(w, b"x")
pid = os.fork()
if not pid:
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    fails(errno.EFBIG, r, os.memfd_create("limit"), 1)
    os._exit(9)
assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -signal.SIGXFSZ
assert os.read(r, 1) == b"x"
os.close(r)
os.close(w)
print("file splice passed")
