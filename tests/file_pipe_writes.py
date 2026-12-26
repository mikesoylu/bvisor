"""Anonymous pipe writev preserves atomic writes, waits and signal delivery."""
import ctypes
import errno
import os
import signal
import time
import tempfile

lib = ctypes.CDLL(None, use_errno=True)
lib.syscall.restype = ctypes.c_long


def put(fd, data):
    return os.writev(fd, [data[:1], b"", data[1:]])


def fill(fd):
    data = b"_".ljust(4096, b"x")
    capacity = 0
    while True:
        try:
            assert os.write(fd, data) == len(data)
            capacity += len(data)
        except BlockingIOError:
            return data * (capacity // len(data))


for mode in (0, os.O_DIRECT):
    rd, wr = os.pipe2(mode | os.O_NONBLOCK)
    alternate = os.dup(wr)
    for size in (1, 2, 17, 4095, 4096):
        chunk = b"a" * size
        for _ in range(4):
            assert put(wr, chunk) == size
            assert os.read(rd, 4096) == chunk
            assert put(alternate, chunk) == size
            assert os.read(rd, 3) == chunk[:3]
            if size > 3 and not mode:
                assert os.read(rd, 4096) == chunk[3:]
    os.close(wr)
    full = fill(alternate)
    try:
        put(alternate, b"no room")
    except BlockingIOError:
        pass
    else:
        raise AssertionError("full pipe")
    assert not os.get_blocking(alternate)
    os.close(alternate)
    got = bytearray()
    while data := os.read(rd, 4096):
        got.extend(data)
    assert got == full
    os.close(rd)

# Linux can wait for a full pipe without keeping the VFS worker busy.
rd, wr = os.pipe2(os.O_NONBLOCK)
full = fill(wr)
os.set_blocking(wr, True)
pid = os.fork()
if not pid:
    os.close(wr)
    time.sleep(0.025)
    os.stat("/tmp")
    with tempfile.NamedTemporaryFile(dir="/tmp") as stream:
        assert stream.write(b"ready") == 5
    received = bytearray()
    while data := os.read(rd, 4096):
        received.extend(data)
        if len(received) == len(full):
            break
    assert received == full
    os.set_blocking(rd, True)
    assert os.read(rd, 8) == b"ok"
    os.close(rd)
    os._exit(0)
os.close(rd)
assert put(wr, b"ok") == 2 and os.get_blocking(wr)
os.close(wr)
assert os.waitpid(pid, 0) == (pid, 0)

# A fault in a later iovec must not consume a valid prefix.
rd, wr = os.pipe2(os.O_NONBLOCK)
header = ctypes.create_string_buffer(b"data")
iov = (ctypes.c_ulong * 4)(ctypes.addressof(header), 4, 0, 4)
assert lib.syscall(20, wr, iov, 2) == -1 and ctypes.get_errno() == errno.EFAULT
try:
    os.read(rd, 4096)
except BlockingIOError:
    pass
else:
    raise AssertionError("fault wrote bytes")

# Test the -1 position via the raw x86-64 pwritev2 ABI.
iov[2], iov[3] = ctypes.addressof(header), 4
assert lib.syscall(328, wr, iov, 2, ctypes.c_long(-1), 0, 0) == 8
assert os.read(rd, 8) == b"datadata"
assert lib.syscall(328, wr, iov, 2, 0, 0, 0) == -1 and ctypes.get_errno() == errno.ESPIPE
os.close(rd)
received = []
old = signal.signal(signal.SIGPIPE, lambda number, frame: received.append(number))
try:
    try:
        put(wr, b"broken")
    except BrokenPipeError:
        pass
    else:
        raise AssertionError("missing EPIPE")
    for _ in range(100):
        if received:
            break
        time.sleep(0.001)
    assert received == [signal.SIGPIPE], received
finally:
    signal.signal(signal.SIGPIPE, old)
    os.close(wr)
print("pipe writes passed")
