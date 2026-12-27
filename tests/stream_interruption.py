"""Interrupted TCP receives must report the consumed prefix exactly once."""
import ctypes as c
import errno
import mmap
import os
import signal
import socket
import struct
import time


lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGALRM, lambda n, frame: seen.append(n))
signal.signal(signal.SIGUSR1, lambda n, frame: seen.append(n))


def receive(reader, op, expected, sig=signal.SIGALRM, storage=None):
    # Call Linux directly so Python cannot silently restart an EINTR.
    buf = c.create_string_buffer(b"........", 8) if storage is None else (c.c_char * 8).from_buffer(storage)
    address = c.addressof(buf)
    vec = (c.c_ulong * 4)(address, 2, address + 2, 6)
    header = (c.c_ulong * 7)(0, 0, c.addressof(vec), 2)
    name = c.create_string_buffer(128)
    length = c.c_uint(len(name))
    args = ((header, socket.MSG_WAITALL) if op == 47 else
            (buf, 8, socket.MSG_WAITALL, name, c.byref(length)))
    seen.clear()
    c.set_errno(0)
    signal.setitimer(signal.ITIMER_REAL, .065 if sig == signal.SIGALRM else 3)
    try:
        n = lib.syscall(op, reader.fileno(), *args)
        code = c.get_errno()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    info = (reader.fileno(), op, n, code, seen, buf.raw)
    if expected:
        assert n == len(expected) and buf.raw == expected.ljust(8, b"."), info
    else:
        assert n == -1 and code == errno.EINTR and buf.raw == b"........", info
    assert seen == [sig], info
    try:
        pending = reader.recv(8, socket.MSG_DONTWAIT | socket.MSG_PEEK)
    except BlockingIOError:
        return
    raise AssertionError((pending, info))


def multiple(writer, reader, storage):
    storage[:] = b"........"
    # Observe both drains before signalling. This also checks that the
    # second wake records a cumulative count and the first isn't replayed.
    signal.siginterrupt(signal.SIGUSR1, False)
    target = os.getpid()
    writer.sendall(b"ab")
    child = os.fork()
    if not child:
        end = time.monotonic() + 2
        for prefix, part in ((b"ab", b"cde"), (b"abcde", b"")):
            while storage[:len(prefix)] != prefix:
                if time.monotonic() > end:
                    os._exit(1)
                time.sleep(.002)
            if part:
                writer.sendall(part)
        os.kill(target, signal.SIGUSR1)
        os._exit(0)
    try:
        receive(reader, 47, b"abcde", signal.SIGUSR1, storage)
    finally:
        assert os.waitpid(child, 0) == (child, 0)


with socket.socket() as server, socket.socket() as client:
    server.bind(("127.0.0.1", 0))
    server.listen()
    client.connect(server.getsockname())
    with server.accept()[0] as peer, peer.dup() as alias:
        for reader, writer in ((alias, client), (client, peer)):
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 2, 0))
            for op in (45, 47):
                writer.sendall(b"abc")
                receive(reader, op, b"abc")
            receive(reader, 47, b"")
            writer.sendall(b"z")
            assert reader.recv(8) == b"z"
        alias.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 0, 0))
        with mmap.mmap(-1, 8) as storage:
            multiple(client, alias, storage)
print("interrupted TCP prefixes passed")
