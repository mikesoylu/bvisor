"""One read per anonymous pipe transfer, including packet truncation."""
import ctypes as c
import errno
import mmap
import os
import time

lib = c.CDLL(None, use_errno=True)


def take(fd, size):
    pieces = [bytearray(1), bytearray(), bytearray(size - 1)]
    n = os.readv(fd, pieces)
    return b"".join(pieces)[:n]


for mode in (0, os.O_DIRECT):
    rd, wr = os.pipe2(mode | os.O_NONBLOCK)
    alias = os.dup(rd)
    try:
        take(alias, 64)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("no writer data")
    for i in range(16):
        data = bytes([i]) * (129 + i)
        assert os.write(wr, data) == len(data)
        assert take(rd, 42) == data[:42]
        if not mode:
            assert take(alias, 65536) == data[42:]
        assert os.write(wr, b"next") == 4
        assert take(alias, 32) == b"next"
    assert not os.get_blocking(alias)
    os.close(rd)
    os.close(wr)
    assert take(alias, 8) == b""
    os.close(alias)

# A blocked read cannot hold the supervisor or its worker hostage. Let a
# forked child perform VFS calls before filling the pipe. EOF after a
# partial read must become visible as soon as that child closes its end.
rd, wr = os.pipe()
pid = os.fork()
if not pid:
    os.close(rd)
    time.sleep(0.025)
    os.stat("/")
    assert os.write(wr, b"data") == 4
    os.close(wr)
    os._exit(0)
os.close(wr)
assert take(rd, 32) == b"data"
assert os.waitpid(pid, 0) == (pid, 0)
assert take(rd, 32) == b""
assert os.get_blocking(rd)
os.close(rd)

# A descendant uses pinned memory for copyout. A short pipe read into a
# single buffer spanning pages must leave both surrounding regions alone.
rd, wr = os.pipe()
payload = bytes(range(256)) * 16
assert os.write(wr, payload) == len(payload)
os.close(wr)
pid = os.fork()
if not pid:
    with mmap.mmap(-1, 12288, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as area:
        area[:] = b"!" * len(area)
        with memoryview(area)[4093:12285] as target:
            assert os.readv(rd, [target]) == len(payload)
            assert os.readv(rd, [target]) == 0
        assert area[:] == b"!" * 4093 + payload + b"!" * 4099
    os._exit(0)
os.close(rd)
assert os.waitpid(pid, 0) == (pid, 0)

# A fault before the first byte must not drain the next packet.
class IOV(c.Structure):
    _fields_ = [("base", c.c_void_p), ("size", c.c_size_t)]


rd, wr = os.pipe()
assert os.write(wr, b"safe") == 4
vectors = (IOV * 2)(IOV(None, 1), IOV(None, 3))
assert lib.readv(rd, vectors, 2) == -1 and c.get_errno() == errno.EFAULT
assert take(rd, 4) == b"safe"
# A temporary worker or supervisor reference must not delay EPIPE.
os.close(rd)
try:
    os.write(wr, b"x")
except BrokenPipeError:
    pass
else:
    raise AssertionError("leaked temporary reader")
os.close(wr)
print("pipe reads passed")
