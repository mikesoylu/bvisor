"""Descriptor lifetime, byte counts and status flags on aliases."""
import ctypes
import errno
import fcntl
import os
import socket
import struct
import sys
import termios


def count(fd):
    raw = fcntl.ioctl(fd, termios.FIONREAD, bytes(4))
    return struct.unpack('i', raw)[0]


def blocking(fd, alias, enable):
    fcntl.ioctl(fd, termios.FIONBIO, struct.pack('i', int(not enable)))
    assert os.get_blocking(alias) == enable


def set_status(fd, flags):
    fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def check_pipe(flags):
    reader, writer = os.pipe2(flags)
    duplicate = os.dup(reader)
    assert count(reader) == count(writer) == 0
    for value in [True, False]:
        blocking(reader, duplicate, value)
        blocking(writer, writer, value)
    set_status(duplicate, os.O_NONBLOCK | os.O_APPEND)
    blocking(reader, duplicate, False)
    assert fcntl.fcntl(reader, fcntl.F_GETFL) & os.O_APPEND
    set_status(reader, os.O_NONBLOCK)
    assert os.write(writer, b'first') == 5
    assert os.write(writer, b'second') == 6
    assert count(duplicate) == count(writer) == 11
    assert os.read(reader, 2) == b'fi'
    expected = b'second' if flags & os.O_DIRECT else b'rstsecond'
    assert count(duplicate) == len(expected)
    assert os.read(duplicate, 16) == expected
    os.close(reader)
    os.close(duplicate)
    try:
        os.write(writer, b'end')
    except BrokenPipeError:
        pass
    else:
        raise AssertionError('reader retained')
    os.close(writer)


def eof():
    for i in range(40):
        r, w = os.pipe2(os.O_NONBLOCK)
        old = os.dup(w)
        os.close(w)
        assert fcntl.fcntl(old, fcntl.F_GETPIPE_SZ) >= 4096
        set_status(old, os.O_NONBLOCK)
        assert count(old) == 0
        os.close(old)
        assert os.read(r, 1) == b''
        os.close(r)


def last_pin():
    # No operation that traps again can intervene before closing the
    # last reader. This also exercises proxies without a file worker.
    for op in [os.dup, os.fstat, os.get_blocking, lambda fd: fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)]:
        for _ in range(12):
            reader, writer = os.pipe2(os.O_NONBLOCK)
            value = op(reader)
            os.close(reader)
            if op is os.dup:
                os.close(value)
            try:
                os.write(writer, b'x')
            except BrokenPipeError:
                pass
            else:
                raise AssertionError(('reader retained by query', op))
            os.close(writer)


def memory_file():
    f = os.memfd_create('status')
    alias = os.dup(f)
    assert os.write(f, b'hello') == 5
    os.lseek(alias, 1, 0)
    assert count(alias) == 4
    set_status(alias, os.O_APPEND | os.O_NONBLOCK)
    assert not os.get_blocking(f)
    blocking(f, alias, True)
    assert fcntl.fcntl(alias, fcntl.F_GETFL) & os.O_APPEND
    assert os.write(f, b'!') == 1
    assert os.pread(f, 6, 0) == b'hello!'
    os.lseek(f, 9, 0)
    assert count(f) == -3
    os.close(f)
    os.close(alias)


def errors():
    lib = ctypes.CDLL(None, use_errno=True)
    r, w = os.pipe()
    for code in (termios.FIONBIO, termios.FIONREAD):
        assert lib.ioctl(r, code, None) == -1 and ctypes.get_errno() == errno.EFAULT
        assert lib.ioctl(-1, code, None) == -1 and ctypes.get_errno() == errno.EBADF
    os.close(w)
    os.close(r)
    pair = (ctypes.c_int * 2)(-1, -1)
    for invalid in ([1, 0x80, 0x80880] if 'guest' in sys.argv else [1]):
        assert lib.pipe2(pair, invalid) == -1 and ctypes.get_errno() == errno.EINVAL
        assert list(pair) == [-1, -1]


for flags in [0, os.O_CLOEXEC | os.O_NONBLOCK, os.O_DIRECT | os.O_NONBLOCK]:
    check_pipe(flags)
eof()
last_pin()
memory_file()
errors()
left, right = socket.socketpair()
with left, right:
    blocking(left, left.fileno(), False)
    assert right.send(b'next') == 4 and count(left) == 4
print('stream controls passed')
