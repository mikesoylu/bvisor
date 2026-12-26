"""sendfile positions, output errors, resource limits and transport fallback."""
import ctypes as c
import errno
import fcntl
import mmap
import os
import resource
import signal
import socket
import tempfile

libc = c.CDLL(None, use_errno=True)
payload = bytes(range(256)) * 4097
limit = 1 << 20


def fails(number, *args):
    try:
        os.sendfile(*args)
    except OSError as exc:
        assert exc.errno == number, (args, exc)
    else:
        raise AssertionError(args)


def test(a, b):
    assert os.write(a, payload) == len(payload)
    os.lseek(a, 16, 0)
    os.lseek(b, 3, 0)
    x, y = os.dup(a), os.dup(b)
    # The input and output slots share offsets with their aliases.
    assert os.sendfile(y, x, None, 65539) == 65539
    assert os.lseek(a, 0, 1) == 16 + 65539
    assert os.lseek(b, 0, 1) == 3 + 65539
    assert os.pread(b, 65539, 3) == payload[16:16 + 65539]
    assert os.sendfile(b, a, 7, limit) == limit
    assert os.lseek(x, 0, 1) == 16 + 65539
    assert os.pread(b, limit, 3 + 65539) == payload[7:7 + limit]
    assert os.sendfile(y, a, len(payload) - 3, 4096) == 3
    assert os.sendfile(b, a, len(payload), 4096) == 0
    assert os.sendfile(y, x, 5, limit + 1) == limit + 1
    assert os.sendfile(b, a, None, 0) == 0
    flags = fcntl.fcntl(b, fcntl.F_GETFL)
    fcntl.fcntl(y, fcntl.F_SETFL, flags | os.O_APPEND)
    fails(errno.EINVAL, y, a, 5, 10)
    fcntl.fcntl(y, fcntl.F_SETFL, flags)
    os.lseek(b, 0, 0)
    for k in (100, len(payload)):
        with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
            page[:8] = k.to_bytes(8, "little")
            cell = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
            assert libc.mprotect(cell, 4096, 1) == 0
            c.set_errno(0)
            assert libc.sendfile(b, a, cell, c.c_size_t(7)) == -1 and c.get_errno() == errno.EFAULT
            assert os.lseek(y, 0, 1) == 7 and os.pread(y, 7, 0) == payload[100:107]
    old = resource.getrlimit(resource.RLIMIT_FSIZE)
    prior = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (12, old[1]))
        assert os.sendfile(b, a, 2, 10) == 5
        fails(errno.EFBIG, y, x, 1, 1)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old)
        signal.signal(signal.SIGXFSZ, prior)
    left, right = socket.socketpair()
    with left, right:
        assert os.sendfile(left.fileno(), x, 28, 29) == 29
        assert right.recv(32) == payload[28:57]
    reader, writer = os.pipe()
    assert os.sendfile(writer, x, 40, 7) == 7
    os.close(writer)
    assert os.read(reader, 9) == payload[40:47]
    os.close(reader)
    for fd in (x, y, a, b):
        os.close(fd)


with tempfile.TemporaryDirectory(dir="/tmp") as directory:
    fds = [os.open(f"{directory}/{name}", os.O_CREAT | os.O_RDWR, 0o600) for name in ("a", "b")]
    test(*fds)
test(os.memfd_create("src", 11), os.memfd_create("dst", 11))
print("file sends passed")
