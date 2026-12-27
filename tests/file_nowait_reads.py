"""Per-call nonblocking reads do not change shared pipe flags."""
import errno
import fcntl
import os
import signal

signal.alarm(6)
read, write = os.pipe()
alias = os.dup(read)
assert os.get_blocking(read)
for fd in (read, alias):
    for blocked in (False, True):
        os.set_blocking(alias, blocked)
        old = fcntl.fcntl(read, fcntl.F_GETFL)
        head, tail = bytearray(b"??"), bytearray(b"????")
        parts = [head, bytearray(), tail]
        try:
            os.preadv(fd, parts, -1, os.RWF_NOWAIT)
        except BlockingIOError as e:
            assert e.errno == errno.EAGAIN
        else:
            raise AssertionError("an empty pipe has no bytes to return")
        assert head + tail == b"??????"
        os.write(write, b"abc")
        assert os.preadv(fd, parts, -1, os.RWF_NOWAIT) == 3
        assert head + tail == b"abc???"
        assert fcntl.fcntl(read, fcntl.F_GETFL) == old
        os.write(write, b"12345678")
        assert os.preadv(fd, parts, -1, os.RWF_NOWAIT) == 6
        assert head + tail == b"123456"
        assert os.read(alias, 2) == b"78"
        try:
            os.preadv(fd, parts, 0, os.RWF_NOWAIT)
        except OSError as e:
            assert e.errno == errno.ESPIPE
        else:
            raise AssertionError("positioned pipe read accepted")
os.close(write)
assert os.preadv(read, parts, -1, os.RWF_NOWAIT) == 0
assert head + tail == b"123456"
signal.alarm(0)
print("nonblocking pipe reads passed")
