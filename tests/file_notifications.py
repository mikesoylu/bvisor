"""Inotify returns whole records and aliases drain the same queue."""
import ctypes
import errno
import fcntl
import os
import select
import struct
import tempfile
import threading


def rejected(code, operation, *args):
    try:
        operation(*args)
    except OSError as error:
        assert error.errno == code, (error, code)
    else:
        raise AssertionError((code, operation))


def record(raw):
    wd, mask, cookie, length = struct.unpack_from("=iIII", raw)
    name = raw[16:16 + length]
    assert len(name) == length and not length % 16
    assert name == name.rstrip(b"\0").ljust(length, b"\0")
    return wd, mask, cookie, name.rstrip(b"\0"), raw[16 + length:]


lib = ctypes.CDLL(None, use_errno=True)
with tempfile.TemporaryDirectory() as root:
    fd = lib.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    assert fd >= 0
    wd = lib.inotify_add_watch(fd, os.fsencode(root), 0x1c0)
    assert wd > 0
    alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 516)
    assert os.get_blocking(fd) is False
    poller = select.poll()
    poller.register(alias, select.POLLIN)
    for cycle in range(8):
        x = fd if cycle % 2 else alias
        y = alias if cycle % 2 else fd
        source = "a" * (1 + cycle * 5)
        dest = "b" * (2 + cycle * 7)
        os.mkdir(root + "/" + source)
        os.rename(root + "/" + source, root + "/" + dest)
        assert poller.poll(0)
        rejected(errno.EINVAL, os.read, x, 15)
        rejected(errno.EINVAL, os.readv, y, [bytearray(17)])
        size = 16 + (len(source) // 16 + 1) * 16
        assert record(os.read(x, size)) == (wd, 0x40000100, 0, source.encode(), b"")
        out = bytearray(b"X" * 65536)
        n = os.readv(y, [out])
        assert out[n:] == b"X" * (65536 - n)
        a, b, cookie, name, rest = record(out[:n])
        assert (a, b, name) == (wd, 0x40000040, source.encode()) and cookie
        assert record(rest) == (wd, 0x40000080, cookie, dest.encode(), b"")
        assert not poller.poll(0)
        rejected(errno.EAGAIN, os.read, x, 32)
        rejected(errno.EAGAIN, os.readv, y, [bytearray(65536)])
        os.rmdir(root + "/" + dest)

    # The first iovec must fit an entire record. If a later one is
    # short, return only the records already consumed. A short read into
    # the first buffer leaves the rest of the vector untouched.
    for i, sizes in enumerate(((32, 32), (32, 16), (48, 32), (32, 32, 32))):
        names = [f"entry{i}{suffix}" for suffix in ("a", "b")]
        for name in names:
            os.mkdir(root + "/" + name)
        buffers = [bytearray(b"!" * n) for n in sizes]
        n = os.readv(alias if i % 2 else fd, buffers)
        wanted = 64 if i in (0, 3) else 32
        assert n == wanted, (sizes, n)
        raw = b"".join(buffers)
        assert raw[n:] == b"!" * (len(raw) - n)
        assert record(raw[:32])[3] == names[0].encode()
        second = raw[32:64] if n == 64 else os.read(fd, 32)
        assert record(second)[3] == names[1].encode()
        assert not poller.poll(0)

    # Never join separate iovecs to fit a record. A toggled, blocking
    # description and one shared with a child stay with the application.
    os.mkdir(root + "/one")
    rejected(errno.EINVAL, os.readv, fd, [bytearray(16), bytearray(16)])
    rejected(errno.EINVAL, os.readv, alias, [bytearray(), bytearray(32)])
    os.set_blocking(alias, True)
    assert record(os.read(fd, 4096))[3] == b"one"
    os.set_blocking(fd, False)
    os.mkdir(root + "/two")
    child = os.fork()
    if not child:
        assert record(os.read(alias, 4096))[3] == b"two"
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    rejected(errno.EAGAIN, os.read, fd, 4096)
    os.mkdir(root + "/three")
    assert record(os.read(fd, 4096))[3] == b"three"

    # A worker may use the alias while it is live. The original task
    # can re-establish exclusive ownership after it has exited.
    worker = threading.Thread(target=os.mkdir, args=(root + "/four",))
    worker.start()
    worker.join()
    first = bytearray(32)
    assert os.readv(alias, [first, bytearray(32)]) == 32
    assert record(first)[3] == b"four"
    assert lib.inotify_rm_watch(alias, wd) == 0
    assert record(os.read(fd, 4096)) == (wd, 0x8000, 0, b"", b"")
    os.close(alias)
    os.close(fd)
print("notification reads passed")
