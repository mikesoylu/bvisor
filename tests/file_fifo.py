"""Data transfers through private tmpfs FIFOs, including unlinked names."""
import ctypes
import errno
import os
import signal
import tempfile
import time

lib = ctypes.CDLL(None, use_errno=True)
lib.tee.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_uint]
lib.tee.restype = ctypes.c_ssize_t


def pair(root, n, mode):
    if not mode:
        return os.pipe2(os.O_NONBLOCK)
    path = root + f"/fifo-{n}"
    os.mkfifo(path)
    rd = os.open(path, os.O_NONBLOCK | os.O_RDONLY)
    wr = os.open(path, os.O_NONBLOCK | os.O_WRONLY)
    if mode == 2:
        os.unlink(path)
    return rd, wr


with tempfile.TemporaryDirectory(dir="/tmp") as directory:
    for i, (left, right) in enumerate(((1, 1), (2, 0), (0, 2), (2, 1))):
        reader, writer = pair(directory, i * 2, left)
        sink, dest = pair(directory, i * 2 + 1, right)
        alias = os.dup(dest)
        os.close(dest)
        assert lib.tee(reader, alias, 1024, 2) == -1 and ctypes.get_errno() == errno.EAGAIN
        for j in range(8):
            record = bytes([i, j]) * 49
            assert os.write(writer, record) == len(record)
            assert lib.tee(reader, alias, 2048, 2) == len(record)
            assert os.read(sink, 1024) == record
            assert os.splice(reader, alias, 2048, flags=2) == len(record)
            assert os.read(sink, 1024) == record
        with open(directory + "/data", "w+b", buffering=0) as f:
            payload = b"abcdefgh"
            assert f.write(payload) == len(payload)
            assert os.sendfile(alias, f.fileno(), 2, 4) == 4
            assert f.tell() == len(payload) and os.read(sink, 8) == b"cdef"
            assert os.splice(f.fileno(), alias, 8, offset_src=0, flags=2) == 8
            assert os.read(sink, 8) == payload
            assert os.write(writer, b"test") == 4
            assert os.splice(reader, f.fileno(), 8, offset_dst=1, flags=2) == 4
            assert os.pread(f.fileno(), 8, 0) == b"atestfgh"
        os.close(writer)
        assert os.splice(reader, alias, 1, flags=2) == 0
        os.close(alias)
        assert os.read(sink, 1) == b""
        os.close(sink)
        os.close(reader)

    src, tx = os.pipe()
    rx, out = pair(directory, 11, 2)
    assert os.write(tx, b"safe") == 4
    os.close(rx)
    delivered = []
    old = signal.signal(signal.SIGPIPE, lambda signum, frame: delivered.append(signum))
    try:
        try:
            os.splice(src, out, 4, flags=2)
        except BrokenPipeError:
            pass
        else:
            raise AssertionError("missing EPIPE")
        for _ in range(100):
            if delivered:
                break
            time.sleep(0.001)
        assert delivered == [signal.SIGPIPE], delivered
        assert os.read(src, 4) == b"safe"
    finally:
        signal.signal(signal.SIGPIPE, old)
        for fd in (src, tx, out):
            os.close(fd)
print("fifo transfers passed")
