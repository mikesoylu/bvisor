"""Scalar fcntl queries with replaced, shared and inherited file table entries."""

import ctypes
import errno
import fcntl
import os
import socket
import tempfile
import threading


def missing(first, second):
    try:
        fcntl.fcntl(first, 1027, second)
    except OSError as exc:
        assert exc.errno == errno.EBADF, exc
    else:
        raise AssertionError((first, second))


lib = ctypes.CDLL(None, use_errno=True)
with tempfile.TemporaryDirectory(dir="/tmp") as base:
    name = base + "/input"
    one = os.open(name, os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)
    other = os.open(name, os.O_RDWR)
    alias = os.dup(one)
    for _ in range(8):
        assert fcntl.fcntl(one, 1027, alias) == 1
        assert fcntl.fcntl(alias, 1027, other) == 0
        assert fcntl.fcntl(alias, 1028) == 1
        assert fcntl.fcntl(other, 1028) == 0
        assert fcntl.fcntl(one, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR

    # A pair of previously untouched path-only opens needs no import.
    path = os.open(name, os.O_PATH)
    separate = os.open(name, os.O_PATH)
    assert fcntl.fcntl(path, 1027, separate) == 0
    os.close(path)
    os.close(separate)

    # Linux truncates each fd and cmd to an unsigned int.
    def word(n):
        return ctypes.c_ulong((0xdeadbeef << 32) | n)

    assert lib.syscall(72, word(one), word(1027), word(alias)) == 1
    assert lib.syscall(72, word(one), word(1027), word(other)) == 0
    os.close(alias)
    missing(one, alias)
    missing(alias, one)
    missing(alias, alias)
    os.dup2(other, alias)
    assert fcntl.fcntl(one, 1027, alias) == 0

    child = os.fork()
    if not child:
        os.dup2(one, alias)
        assert fcntl.fcntl(one, 1027, alias) == 1
        assert fcntl.fcntl(other, 1027, alias) == 0
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    assert fcntl.fcntl(other, 1027, alias) == 1

    # Replacing the slot in another thread must preserve self identity.
    done = threading.Event()

    def replace():
        for source in (one, other) * 24:
            os.dup2(source, alias)
        done.set()

    worker = threading.Thread(target=replace)
    worker.start()
    for _ in range(48):
        assert fcntl.fcntl(alias, 1027, alias) == 1
    worker.join()
    assert done.is_set()
    assert fcntl.fcntl(one, 1027, alias) == 0
    for fd in (one, alias, other):
        os.close(fd)

left, right = socket.socketpair()
with left as sock, right:
    assert fcntl.fcntl(sock, 1027, right.fileno()) == 0
    alias = os.dup(sock.fileno())
    assert fcntl.fcntl(sock, 1027, alias) == 1
    os.close(alias)

read, write = os.pipe()
assert fcntl.fcntl(read, 1027, write) == 0
assert fcntl.fcntl(read, fcntl.F_GETPIPE_SZ) == fcntl.fcntl(write, fcntl.F_GETPIPE_SZ)
os.close(write)
assert os.read(read, 1) == b""
os.close(read)
print("file description queries passed")
