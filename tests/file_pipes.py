"""Anonymous pipe pairs, partial copies, readiness, EOF and caller SIGPIPE."""
import ctypes as c
import errno
import os
import signal
import tempfile

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long


def transfer(nr, src, dst, size, flags=0, error=0):
    args = (src, None, dst, None, size, flags) if nr == 275 else (src, dst, size, flags)
    val = lib.syscall(nr, *args)
    assert val >= 0 if not error else val == -1 and c.get_errno() == error, (nr, val, c.get_errno())
    return val


def pair(nr, packet):
    source, writer = os.pipe2(packet)
    reader, target = os.pipe2(packet)
    alias = os.dup(source)
    os.close(source)
    transfer(nr, alias, target, 4, 2, errno.EAGAIN)
    transfer(nr, alias, writer, 4, 2, errno.EINVAL)
    transfer(nr, writer, target, 4, 2, errno.EBADF)
    assert transfer(nr, alias, target, 0) == 0
    for i in range(16):
        block = bytes([i]) * 199
        assert os.write(writer, block) == len(block)
        flags = i & (7 if nr == 275 else 2)
        assert transfer(nr, alias, target, 65536, flags) == len(block)
        if nr == 276:
            assert os.read(alias, 512) == block
        assert os.read(reader, 512) == block
    os.close(writer)
    assert transfer(nr, alias, target, 32) == 0
    os.close(target)
    assert os.read(reader, 32) == b""
    os.close(alias)
    os.close(reader)


for op in (275, 276):
    pair(op, 0)
    pair(op, os.O_DIRECT)
    r, w = os.pipe()
    done, send = os.pipe()
    os.write(w, b"before")
    assert transfer(op, r, send, 3) == 3
    assert os.read(done, 6) == b"bef"
    assert os.read(r, 6) == (b"ore" if op == 275 else b"before")
    # A blocking call on empty input may sleep while the writer needs
    # the same runtime for file operations and a pipe write.
    pid = os.fork()
    if not pid:
        os.close(r)
        os.close(send)
        os.close(done)
        with tempfile.TemporaryFile(dir="/tmp") as tmp:
            tmp.write(b"live")
        os.write(w, b"live")
        os._exit(0)
    os.close(w)
    assert transfer(op, r, send, 64) == 4
    assert os.waitpid(pid, 0) == (pid, 0)
    assert os.read(done, 8) == b"live"
    os.close(send)
    os.close(done)
    os.close(r)
    # A pipe without a reader has to signal the caller. A copy that
    # reports EPIPE in a worker must leave the source untouched.
    r, w = os.pipe()
    gone, send = os.pipe()
    os.close(gone)
    os.write(w, b"z")
    pid = os.fork()
    if not pid:
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        transfer(op, r, send, 1, 2, errno.EPIPE)
        os._exit(9)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -signal.SIGPIPE
    transfer(op, r, send, 1, 2, errno.EPIPE)
    assert os.read(r, 1) == b"z"
    for fd in (r, w, send):
        os.close(fd)
print("pipe pairs passed")
